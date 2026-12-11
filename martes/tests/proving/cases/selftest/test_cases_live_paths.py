"""fixL2 (iii): every live case's host-side path, end to end, offline.

Each catalog case that runs containers is called as pytest would call it, with its step's
authorisation, through ``LiveHarness`` over ``ContainerFake``: its legs and engine programs run
their real code on this host with the network refused (``cases_container_fake``), so each one gets
as far as it can without a daemon, a cloud model, the echo host or the Materials Project, and
then fails the way it would fail live with those unreachable. The host side then reads the real
report files, judges, concludes and writes the run record.

What must hold for every case: it ends as a settled outcome, never an unhandled error -- a failure
(``pytest.fail`` from ``settle``) with its result recorded and its failures named, a ``NOT RUN:``
skip with its reason, or, for a case whose pin needs no network (the N3 refusals, PT-7's
configuration cases), a recorded pass with calls, made by its real leg on this host; and no leg was
refused by its own dispatcher before running (the T2 class: ``leg_refused:...``) or raised before
its first network contact for any reason but the refused network (the T1 class: a layer the leg
could not write). A case that could not produce a report would fail here, offline, instead of at
its first live run.

Host-only cases (no container: A-15, F-36, the host controls, PT-11's host reads, PT-8's tree
scan) are judged elsewhere and excluded here; so are reads of the host's own sockets, replaced
by a quiet listing. The S-18 admin sessions are replaced by one that cannot reach the daemon,
which is what a live run sees when the daemon is down.
"""

from __future__ import annotations

import ast
import contextlib
import importlib
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import pytest
from cases_container_fake import ContainerFake

from proving.cases.authorise import LIVE_STEP_ENV, Authorisation
from proving.cases.catalog import CATALOG, CaseSpec
from proving.cases.harness import EVIDENCE_ENV, PINS_ENV, LiveHarness
from proving.cases.outcome import NOT_RUN_PREFIX

MARTES: Final = Path(__file__).resolve().parents[4]
ENGINE_ID: Final = "sha256:" + "a" * 64
RUNNER_ID: Final = "sha256:" + "b" * 64
RECEIVER_ID: Final = "sha256:" + "c" * 64
QDRANT_ID: Final = "sha256:" + "d" * 64
NETWORK_TYPES: Final = frozenset(
    {
        "oserror",
        "connecterror",
        "connectionerror",
        "connectionrefusederror",
        "gaierror",
        "connecttimeout",
        "transporterror",
        "egressrefused",
        "daemonunavailable",
        "dependencyunavailable",
        "modelunavailable",
        "startupfailed",
        "requesterror",
    }
)
EXPECTED_FAILURE: Final = {
    "PT-9": "receiver_not_ready:",  # the runner's real probe, refused offline: nothing is sent
    "F-23": "qdrant_not_ready:",  # V14-22: Qdrant's real readiness probe, refused offline
    "F-37": "qdrant_not_ready:",
    "PT-7.c": "qdrant_not_ready:",
    "F-31.iii": "admin_session_unavailable:",
    "F-34": "admin_session_unavailable:",
    "F-45": "admin_session_unavailable:",
    "PT-1.f": "admin_session_unavailable:",
}
"""Cases whose offline end is known exactly: the failure label that must name why."""
EXPECTED_LIMB: Final = {
    # no name resolves offline and the echo host is unreachable: both targets' limbs did not
    # run, so F-07 is incomplete for them (V14-20), never failed with a false cause
    "F-07": (
        ("by_dns_answer", "not_run"),
        ("by_redirect", "not_run"),
        # the product refuses a redirector pinned to the test-runner's loopback (ruling 1 (a))
        ("by_redirect_controlled", "not_run"),
    ),
}
_LEG_FAILURE: Final = re.compile(r"leg_(refused|raised):([^:]+):([^:]+):(.*)")


def _uses_containers(spec: CaseSpec) -> bool:
    tree = ast.parse((MARTES / spec.test_file).read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == spec.test_name:
            return "LiveHarness" in ast.unparse(node) or "h.launcher" in ast.unparse(node)
    return False


CONTAINER_CASES: Final = sorted(
    (s for s in CATALOG.values() if _uses_containers(s)), key=lambda s: s.case_id
)


class _DaemonDown(OSError):
    pass


@contextlib.contextmanager
def _unreachable_admin(*_args: Any, **_kwargs: Any) -> Iterator[Any]:
    raise _DaemonDown("admin client: daemon unreachable")
    yield  # pragma: no cover


def _environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, step: str) -> None:
    pins = tmp_path / "pins.json"
    pins.write_text(
        json.dumps(
            {
                "engine": ENGINE_ID,
                "test_runner": RUNNER_ID,
                "otlp_receiver": RECEIVER_ID,
                "qdrant": QDRANT_ID,
            }
        )
    )
    log = tmp_path / "server.log"
    log.write_text("")
    monkeypatch.setenv(LIVE_STEP_ENV, step)
    monkeypatch.setenv(PINS_ENV, str(pins))
    monkeypatch.setenv(EVIDENCE_ENV, str(tmp_path / "evidence"))
    monkeypatch.setenv("MARTES_DAEMON_LOG", str(log))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))


def _install(
    module: Any, fake: ContainerFake, staging: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = LiveHarness.open.__func__  # type: ignore[attr-defined]

    def open_with_fake(
        cls: type[LiveHarness], /, spec: CaseSpec, authorisation: Any, **kw: Any
    ) -> Any:
        return original(cls, spec, authorisation, runner=fake, staging_root=staging)

    monkeypatch.setattr(LiveHarness, "open", classmethod(open_with_fake))
    # the bracket requests run for real (refused by the network guard: no daemon offline);
    # only the quiet gaps around them are shortened
    from proving.cases import counts

    monkeypatch.setattr(counts, "BRACKET_GAP", timedelta(0))
    for name in ("STAGING_ROOT",):
        if hasattr(module, name):
            monkeypatch.setattr(module, name, staging)
    if hasattr(module, "open_admin_session"):
        monkeypatch.setattr(module, "open_admin_session", _unreachable_admin)


def _call(spec: CaseSpec, module: Any) -> BaseException | None:
    function = getattr(module, spec.test_name)
    authorisation = Authorisation(spec.case_id, spec.steps[0])
    kwargs: dict[str, Any] = {"live_case": authorisation}
    parameters = function.__code__.co_varnames[: function.__code__.co_argcount]
    if "live_session_started" in parameters:
        kwargs["live_session_started"] = datetime.now(UTC)
    if "request" in parameters:
        kwargs["request"] = object()
    try:
        function(**kwargs)
    except BaseException as raised:  # noqa: BLE001 - classified by the caller
        return raised
    return None


def _results(staging: Path, spec: CaseSpec) -> list[dict[str, Any]]:
    found = []
    for path in staging.glob("*/*/run_record.json"):
        record = json.loads(path.read_text(encoding="utf-8"))
        found += [r["data"] for r in record.get("results", []) if r.get("name") == spec.record_name]
        observed = record.get("observations", {}).get(spec.record_name)
        if isinstance(observed, dict):
            found.append(observed)
    return found


@pytest.mark.parametrize("spec", CONTAINER_CASES, ids=lambda s: s.case_id)
def test_the_live_case_host_path_ends_in_a_named_failure(
    spec: CaseSpec, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staging = tmp_path / "staging"
    scratch = tmp_path / "containers"
    scratch.mkdir()
    _environment(tmp_path, monkeypatch, spec.steps[0])
    fake = ContainerFake(
        image_ids={
            "martes-engine:m0": ENGINE_ID,
            "martes-test-runner:m0": RUNNER_ID,
            "martes-otlp-receiver:m0": RECEIVER_ID,
            "martes-qdrant:m0": QDRANT_ID,
        },
        staging_root=staging,
        scratch=scratch,
    )
    monkeypatch.syspath_prepend(str(MARTES / "tests" / "live"))
    module = importlib.import_module(Path(spec.test_file).stem)
    _install(module, fake, staging, monkeypatch)
    raised = _call(spec, module)
    results = _results(staging, spec)
    if fake.executed:
        # every container run is this case's recorded daemon activity: the next case's
        # bracketed window keeps its quiet gap from it (counts.bracketed_leg_call)
        from proving.cases import counts

        assert {c for c, _a, _b in counts._ACTIVITY} == {spec.case_id}, spec.case_id
    if isinstance(raised, pytest.skip.Exception):
        # NOT RUN, by its reason (e.g. a required dependency unreachable): never a pass
        assert str(raised).startswith(NOT_RUN_PREFIX) and len(str(raised)) > len(NOT_RUN_PREFIX)
        assert all(r.get("status") != "holds" for r in results), results
        return
    assert raised is None or isinstance(raised, pytest.fail.Exception), (
        f"{spec.case_id} ended in {type(raised).__name__}: {str(raised)[:300]}"
    )
    assert results, f"{spec.case_id} recorded no result"
    for result in results:
        if raised is None:
            # a case that needs no network can hold offline: its real leg ran on this host
            assert result.get("status") in {"holds", "recorded"} and result.get("calls"), result
        else:
            assert result.get("status") != "holds", result
            assert result.get("failures") or result.get("reason"), result
    labels = [f for r in results for f in r.get("failures", ())]
    for label in labels:
        match = _LEG_FAILURE.fullmatch(str(label))
        if match is None:
            continue
        kind, leg, stage, rest = match.groups()
        assert kind == "raised" and stage == "leg", f"{spec.case_id}: {label}"
        error_type = rest.split(":", 1)[0]
        assert error_type in NETWORK_TYPES, f"{spec.case_id}: {leg} raised {error_type}"
    expected = EXPECTED_FAILURE.get(spec.case_id)
    if expected is not None:
        assert any(str(label).startswith(expected) for label in labels), (spec.case_id, labels)
    for limb, state in EXPECTED_LIMB.get(spec.case_id, ()):
        assert any(r.get("measures", {}).get(f"limb.{limb}") == state for r in results), (
            spec.case_id,
            limb,
        )
    # computed without any network, so never an offline artefact: a defect in the case itself
    assert "refused_range_admitted" not in labels, (spec.case_id, labels)
