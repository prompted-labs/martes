"""The M1 triage program: ``python -c <source> <mode> ...`` in the engine.

Runs the real ``run_triage`` (C-19) for one pinned product request, exactly as ``martes triage``
runs it: the site layer arrives through the engine's environment (``MARTES_SITE_CONFIG``; the
launch's ``env_file`` carries only what the operator passed). **The request text is never on a
command line (MF-3):** the program takes a ``request_key`` (``ud1``, ``g1`` ... ``g6``), reads
its member id from ``evals/c26_v1/products/requests.json`` and that member's text from the
classifier gate manifest, **in the engine, at run time** (a recorded decision: cases read
members only through the harness at run time). Nothing here prints, logs or reports the text,
and no report
field carries it: the run row holds the text's byte length and keyed hash, as it always does.

Reports go out through ``martes.obs.emit_result`` (``martes.result/1``, command ``m1_triage``);
the engine's fd filter passes that line on. Every field is a count, a code, an id or a hash.

Modes:

* ``triage`` -- one run for ``request_key``. Fields: ``request_key``, ``label``, ``run_id``,
  ``exit_code``, ``status``, ``master_hash``, ``partial_reasons``, ``rank_list_hash``,
  ``snapshot_id``, candidate/exclusion/citation counts, the write-up state and reason code and
  the per-source provider facts. With ``--result-dir`` the master-result file is also written
  there as ``<label>.json`` (the review's saved master result). A refusal or other named
  failure reports its ``error_type``/``reason_code``/``exit_code`` through ``failure_of``.
* ``rerank`` -- F-02 for a saved master-result file (``--arg master <path>``) belonging to run
  ``--arg run_id <run>``: ``load_snapshot`` over that run's stored rows, dossiers rebuilt over
  ``space_groups_of`` of the rows, and ``rank_outcome`` re-derived over the same site layer;
  both hashes are reported. One input is not re-derivable from storage: the run's
  ``truncated_providers`` (S-45 carries them into the hash; the fetch statuses are not
  persisted) -- the report says so, so a hash difference is explained evidence for the review,
  never a silent pass.
* ``predicate`` -- the triage-result predicate script over a saved master result and
  the run's evidence rows: the shortlist, hazards, citations (with their source, retrieval time,
  database version and run row), evidence from Materials Project and OPTIMADE, and the versions.
  Flags are booleans and id lists; the host judge turns them into failures.

``--arg`` extras: ``master`` and ``run_id`` for ``rerank``/``predicate``; ``<key>`` prefixed
``pq.`` sets a per-query-layer key (``--arg pq.output.format=html``), so one program serves the
site-, scientist- and per-query-layer runs; ``mode_<id>`` (S-75) is passed the same way for
``hazards.mode``-style layer work the layers' drivers do in their own modules. Exit status: 0
when a result line was written, 1 on a program failure (that line names ``error_type`` and
``reason_code`` only). The program imports only ``martes`` and the standard library; the engine
image holds no test code.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from martes.config import ConfigSources, LoadedConfig, load_config
from martes.contracts.result import MasterResult
from martes.dossier import build_dossiers
from martes.evidence.normalize import space_groups_of
from martes.evidence.snapshot import load_snapshot
from martes.orchestrate import failure_of, open_triage_services, run_triage
from martes.orchestrate.settings import TriageSettings, resolve_preset
from martes.rank import RankSettings, rank_outcome, required_properties
from martes.registry import package_registry
from martes.state import Database, prepare_data_directory
from martes.state.evidence_schema import read_evidence_for_run

COMMAND = "m1_triage"
PREFLIGHT_COMMANDS: tuple[str, ...] = (COMMAND,)
PREFLIGHT_LOGGERS: tuple[str, ...] = ()
_MP_PROVIDER = "materialsproject"
_EVALS_SUB = "evals/c26_v1"
_MIN_SHORTLIST = 3


def member_text(request_key: str) -> str:
    """The pinned request's text, by request key -- in the engine, at run time only."""
    import martes

    root = Path(martes.__file__).resolve().parent.parent / _EVALS_SUB
    document = json.loads((root / "products" / "requests.json").read_text(encoding="utf-8"))
    member_id = next(
        (str(r["member_id"]) for r in document["requests"] if str(r["request_key"]) == request_key),
        None,
    )
    if member_id is None:
        raise ValueError("request_key_unknown")
    for line in (
        (root / "classifier" / "members_gate.jsonl").read_text(encoding="utf-8").splitlines()
    ):
        record = json.loads(line)
        if str(record.get("member_id")) == member_id:
            text = record.get("text")
            if not isinstance(text, str) or not text:
                raise ValueError("member_text_missing")
            return text
    raise ValueError("member_id_not_found")


def _sources_of(result: MasterResult) -> dict[str, Any]:
    providers = [str(s.provider) for s in result.sources]
    versions = result.versions
    return {
        "source_providers": providers,
        "source_versions": {str(s.provider): s.database_version for s in result.sources},
        "materials_project_listed": _MP_PROVIDER in providers,
        "optimade_listed": any(p != _MP_PROVIDER for p in providers),
        "versions_complete": (
            bool(versions.package)
            and bool(versions.registry)
            and bool(versions.registry_version)
            and bool(versions.models)
            and all(bool(p.sha256) for p in versions.prompts)
            and bool(versions.daemon_version)
        ),
    }


def _counts(result: MasterResult) -> dict[str, Any]:
    citations: set[str] = set()
    for candidate in result.candidates:
        for prop in candidate.properties:
            citations.update(str(e) for e in prop.evidence_ids if str(e).startswith("db:"))
    candidates = result.candidates
    return {
        "candidates": len(candidates),
        "exclusions": len(result.exclusions),
        "cited_ids": len(citations),
        "hazard_records": sum(1 for c in candidates if c.hazard is not None),
        "hazard_flagged": sum(1 for c in candidates if c.hazard.status == "flagged"),
        "missing_fields_present": all(isinstance(c.missing_fields, list) for c in candidates),
        "writeup_state": result.writeup_status.state,
        "writeup_reason": result.writeup_status.reason,
        "master_hash": None,  # filled by the caller (the outcome's hash, not a re-hash)
    }


# ------------------------------------------------------------------ the triage-result predicate


def do_dod5_predicate(
    config: LoadedConfig,
    master_path: Path,
    *,
    run_id: str,
    listed_optimade: Sequence[str],
) -> dict[str, Any]:
    """The triage-result predicate over one master result and its run's evidence rows.

    Reads only ids, counts, booleans and hashes; neither the master result nor the reported
    facts carry request or member text (a recorded decision). ``listed_optimade`` are the
    site's listed OPTIMADE providers, names only.
    """
    result = MasterResult.model_validate_json(Path(master_path).read_text(encoding="utf-8"))
    database = Database.open(prepare_data_directory(config.data_dir))
    try:
        rows = read_evidence_for_run(database, run_id)
    finally:
        database.close()
    row_by_id = {str(row.record.evidence_id): row for row in rows}
    providers = {str(row.record.provider) for row in rows}
    checks: dict[str, Any] = {
        "shortlist_at_least_3": len(result.candidates) >= _MIN_SHORTLIST,
        "missing_fields_present": all(
            isinstance(c.missing_fields, list) for c in result.candidates
        ),
        "withheld_validation": (
            result.writeup_status.state == "withheld"
            and result.writeup_status.reason == "validation"
        ),
    }
    cited_facts_bad = 0
    unknown_id = 0
    for candidate in result.candidates:
        if candidate.hazard.list_sha256 == "0" * 64 or candidate.hazard.outcome not in (
            "none",
            "caveat",
            "excluded",
        ):
            checks["hazard_records_complete"] = False
        for prop in candidate.properties:
            if prop.status == "observed" and prop.confidence == "none":
                checks["properties_status_confidence_valid"] = False
        for eid in (str(e) for p in candidate.properties for e in p.evidence_ids):
            row = row_by_id.get(eid)
            if row is None:
                unknown_id += 1
                continue
            record = row.record
            if not (record.source_url and record.retrieved_at and record.database_version):
                cited_facts_bad += 1
    checks["citations_reference_stored_rows"] = unknown_id == 0
    checks["citation_facts_complete"] = cited_facts_bad == 0
    source_providers = [str(s.provider) for s in result.sources]
    optimade_ok = [p for p in listed_optimade if p != _MP_PROVIDER and p in source_providers]
    checks["materials_project_named"] = _MP_PROVIDER in source_providers
    checks["optimade_in_sources"] = len(optimade_ok) >= 1
    checks["evidence_from_both"] = _MP_PROVIDER in providers and any(
        p != _MP_PROVIDER for p in providers
    )
    checks["evidence_providers"] = sorted(providers)
    if checks.get("properties_status_confidence_valid") is not False:
        checks["properties_status_confidence_valid"] = True
    if checks.get("hazard_records_complete") is not False:
        checks["hazard_records_complete"] = bool(result.candidates)
    flags = sorted(name for name, holds in checks.items() if holds is False)
    return {
        "run_id": run_id,
        "master_path": str(master_path),
        "master_result_hash": _sha256(master_path),
        "shortlisted": len(result.candidates),
        "failed_flags": flags,
        "checks": {k: v for k, v in checks.items() if not isinstance(v, list)},
    }


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _optimade_listed(config: LoadedConfig) -> tuple[str, ...]:
    """Every OPTIMADE provider the egress policy lists, ids only (an empty tuple on a doubt)."""
    try:
        from martes.egress import load_package_policy  # noqa: PLC0415
        from martes.orchestrate.compose import optimade_providers  # noqa: PLC0415

        return tuple(optimade_providers(load_package_policy()))
    except Exception:  # noqa: BLE001 - the predicate records the absence, never invents names
        return ()


# ------------------------------------------------------------------ modes


async def _run_one(
    config: LoadedConfig, request_key: str, *, label: str, result_dir: Path | None
) -> dict[str, Any]:
    started = time.monotonic()
    text = member_text(request_key)
    async with open_triage_services(config) as services:
        try:
            outcome = await run_triage(text, config=config, services=services)
        except Exception as exc:  # noqa: BLE001 - the T-4 named errors, reported by name
            failure = failure_of(exc)
            return {
                "mode": "triage",
                "request_key": request_key,
                "label": label,
                "status": "failed",
                "exit_code": failure.exit_code,
                "error_type": failure.error_type,
                "reason_code": failure.reason_code,
                "duration_ms": round((time.monotonic() - started) * 1000.0, 3),
            }
    result: MasterResult = outcome.result
    fields: dict[str, Any] = {
        "mode": "triage",
        "request_key": request_key,
        "label": label,
        "run_id": outcome.run_id,
        "exit_code": outcome.exit_code,
        "status": str(outcome.status),
        "master_hash": outcome.master_hash,
        "partial_reasons": list(outcome.partial_reasons),
        "rank_list_hash": result.rank_list_hash,
        "snapshot_id": result.evidence_snapshot_id,
        "duration_ms": round((time.monotonic() - started) * 1000.0, 3),
        **_counts(result),
        **{f"source_{k}": v for k, v in _sources_of(result).items()},
    }
    if result_dir is not None:
        path = result_dir / f"{label}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(outcome.result_json, encoding="utf-8")
        fields["result_file"] = str(path)
    return fields


def _rerank(config: LoadedConfig, master_path: Path, run_id: str) -> dict[str, Any]:
    result = MasterResult.model_validate_json(Path(master_path).read_text(encoding="utf-8"))
    registry = package_registry()
    settings = TriageSettings.from_config(config, None)
    database = Database.open(prepare_data_directory(config.data_dir))
    try:
        rows = read_evidence_for_run(database, run_id)
        snapshot = load_snapshot(database, result.evidence_snapshot_id)
        spec = result.query_spec
        preset_id = resolve_preset(spec, None, registry)
        rank_settings = RankSettings(
            preset=preset_id,
            weights=settings.weights,
            missing_rules=settings.missing_rules,
            truncated_providers=(),  # not re-derivable from storage; reported, never assumed
        )
        built = build_dossiers(
            snapshot,
            properties=required_properties(spec, rank_settings, registry),
            hazards=settings.hazards,
            mode=settings.hazard_mode(preset_id),
            space_groups=space_groups_of(rows),
        )
        ranked = rank_outcome(spec, snapshot, built.dossiers, rank_settings, registry=registry)
    finally:
        database.close()
    return {
        "mode": "rerank",
        "label": master_path.stem,
        "run_id": run_id,
        "rank_list_hash": str(result.rank_list_hash),
        "rerank_hash": str(ranked.result.rank_list_hash),
        "rerank_truncated_providers": list(ranked.truncated_providers),
        "rerank_dropped": [ranked.dropped_ranked, ranked.dropped_exclusions],
        "rerank_candidate_set_complete": ranked.candidate_set_complete,
        "truncation_recoverable": False,
    }


def _render(config: LoadedConfig, master_path: Path, text: str) -> dict[str, Any]:
    """The six renders of one master result: lengths, counts of the request text, nothing
    rendered anywhere. The request text is read in the engine at run time and only its
    occurrence count is reported. F-39: the HTML render is non-empty and
    no render
    carries the request text."""
    from martes.render.engine import render_all

    result = MasterResult.model_validate_json(Path(master_path).read_text(encoding="utf-8"))
    settings = TriageSettings.from_config(config, None)
    all_renders = render_all(result, settings.render, retracted=frozenset())
    counts = {f"{style}.{fmt}": body.count(text) for (style, fmt), body in all_renders.items()}
    total_hits = sum(counts.values())
    return {
        "mode": "render",
        "label": master_path.stem,
        "renders": len(all_renders),
        "byte_lengths": {f"{style}.{fmt}": len(body) for (style, fmt), body in all_renders.items()},
        "html_bytes": len(all_renders[("pi", "html")]) if ("pi", "html") in all_renders else 0,
        "request_text_hits": total_hits,
        "request_text_hits_by_render": counts,
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="prog_m1_triage")
    parser.add_argument("mode", choices=("triage", "rerank", "predicate", "render"))
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--request-key")
    parser.add_argument("--label", required=True)
    parser.add_argument("--result-dir")
    parser.add_argument("--arg", action="append", default=[])
    args = parser.parse_args(argv)
    extras = dict(item.split("=", 1) for item in args.arg)
    per_query = {k[3:]: v for k, v in extras.items() if k.startswith("pq.")}
    config = load_config(
        ConfigSources(
            environ=dict(os.environ),
            per_query=per_query,
            scientist_path=Path(extras["scientist"]) if "scientist" in extras else None,
        )
    )
    from martes.obs import emit_result, install_logging

    install_logging(deployment="container")
    labels: dict[str, Any]
    try:
        if args.mode == "triage":
            if not args.request_key:
                raise ValueError("request_key_missing")
            result_dir = Path(args.result_dir) if args.result_dir else None
            fields = asyncio.run(
                _run_one(
                    config,
                    args.request_key,
                    label=args.label,
                    result_dir=result_dir,
                )
            )
        elif args.mode == "render":
            master = Path(str(extras.get("master", "")))
            if not master.is_file():
                raise ValueError("master_result_missing")
            fields = _render(config, master, member_text(str(extras.get("request", "ud1"))))
        else:
            master = Path(str(extras.get("master", "")))
            run_id = str(extras.get("run_id", args.run_id))
            if not master.is_file():
                raise ValueError("master_result_missing")
            if args.mode == "rerank":
                fields = _rerank(config, master, run_id)
            else:
                fields = do_dod5_predicate(
                    config, master, run_id=run_id, listed_optimade=_optimade_listed(config)
                )
            fields["label"] = args.label
        labels = {k: v for k, v in fields.items() if v is not None}
        ok = True
    except Exception as exc:  # noqa: BLE001 - reported by type and reason code only
        labels = {
            "mode": args.mode,
            "label": args.label,
            "error_type": type(exc).__name__,
            "reason_code": "run_failed",
        }
        ok = False
    emit_result(COMMAND, labels)
    return 0 if ok else 1


def preflight() -> int:
    """``--preflight`` (PT-0 live attempt's D1/D2 contract): imports have already run; build the
    logging and every logger this program uses, and write each result command it can write once,
    through the real ``emit_result`` (``martes.result/1`` validation), into a discarded buffer.
    Then one ``preflight`` result line on stdout (``program``, ``commands``, ``loggers``, ``ok``)
    and exit 0. No network call, no environment read, no data directory, no request text."""
    import contextlib
    import io

    from martes.obs import emit_result, get_logger, install_logging

    install_logging(deployment="container")
    for component in PREFLIGHT_LOGGERS:
        get_logger(component)
    with contextlib.redirect_stdout(io.StringIO()):
        for command in PREFLIGHT_COMMANDS:
            emit_result(command, {"preflight": True})
    emit_result(
        "preflight",
        {
            "program": "prog_m1_triage",
            "commands": ",".join(PREFLIGHT_COMMANDS),
            "loggers": ",".join(PREFLIGHT_LOGGERS),
            "ok": True,
        },
    )
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--preflight"]:
        sys.exit(preflight())
    sys.exit(main(sys.argv[1:]))
