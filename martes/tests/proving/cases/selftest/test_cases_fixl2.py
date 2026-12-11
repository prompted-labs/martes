"""fixL2: one offline test per defect the first live control run hit (T1 to T4; T5 is in
``test_cases_engine_controls``), each failing with its defect put back.

* T1 -- removing a key whose parent table is absent created that table, so ``dumps`` refused the
  layer (F-31 embedding limbs, PT-5 (f)).
* T2 -- the egress legs received one credential: the leg session refused the partial canary set
  and the dispatcher exited 2 with no report; the case said only ``leg_reported_nothing``.
* T3 -- Compose's own progress lines on the attached stderr were judged as the engine's output.
* T4 -- PT-9's program wrote its credentials files under cwd and HOME, on the read-only root.

Nothing here starts a container or opens a socket.
"""

from __future__ import annotations

import ast
import json
import os
import re
import runpy
import stat
from pathlib import Path
from typing import Any, Final

import pytest

from proving.cases.harness import (
    STOPPED_REASON,
    ContainerRun,
    compose_progress,
    leg_failure,
)
from proving.cases.runner import legs_n3, legs_roles, legs_tags
from proving.cases.site import dumps, loads, preflight_bases, with_overrides
from proving.runner.compose import CommandResult

MARTES: Final = Path(__file__).resolve().parents[4]
LIVE: Final = MARTES / "tests" / "live"
ENGINE: Final = MARTES / "tests" / "proving" / "cases" / "engine"
CONTAINER: Final = "martes-17-p17abcdefghijkl-f37-3"
VARIANT_MODULES: Final = (legs_roles, legs_tags, legs_n3)


# ---------------------------------------------------------------- T1


def test_removing_a_key_under_an_absent_table_creates_nothing() -> None:
    base = {"models": {"embedding": {"tag": "embeddinggemma-2:latest"}}}
    out = with_overrides(base, {"models.classifier.tag": None})
    assert out == base
    assert loads(dumps(out)) == base


def test_a_removal_that_empties_a_table_removes_the_table() -> None:
    base = {"models": {"classifier": {"tag": "c:1"}, "embedding": {"tag": "e:1"}}}
    out = with_overrides(base, {"models.classifier.tag": None})
    assert out == {"models": {"embedding": {"tag": "e:1"}}}
    assert loads(dumps(out)) == out


@pytest.mark.parametrize("module", VARIANT_MODULES, ids=lambda m: m.__name__.rsplit(".", 1)[1])
def test_every_layer_variant_a_leg_applies_round_trips_over_every_base(module: Any) -> None:
    """The exact override sets ``config_start``, the tag legs and N3's limbs apply, over the plan
    base (no classifier at M0), a base with a classifier and an empty scientist layer."""
    variants = module.LAYER_VARIANTS()
    assert variants
    for base in preflight_bases():
        for overrides in variants:
            doc = with_overrides(base, overrides)
            assert loads(dumps(doc)) == doc, overrides


def test_config_start_removes_the_other_local_role() -> None:
    overrides = legs_roles.role_overrides("embedding", "e:1", "sha256:" + "1" * 64)
    assert overrides["models.classifier.tag"] is None
    assert legs_roles.role_overrides("none") == {}


# ---------------------------------------------------------------- T2


def _run_leg_calls() -> list[tuple[str, ast.Call]]:
    calls: list[tuple[str, ast.Call]] = []
    sources = [*LIVE.glob("test_live_*.py"), *(MARTES / "tests" / "proving" / "cases").glob("*.py")]
    for path in sorted(sources):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "run_leg"
            ):
                calls.append((path.name, node))
    return calls


def test_no_live_case_narrows_a_legs_credentials() -> None:
    """A leg always gets the whole canary set: ``run_leg`` takes no ``credentials`` argument and
    no case passes one (the S-17 egress legs passed a single name)."""
    calls = _run_leg_calls()
    assert len(calls) >= 10
    narrowed = [name for name, call in calls if any(k.arg == "credentials" for k in call.keywords)]
    assert narrowed == []


def _container(code: int = 2, *, stopped: str | None = None) -> ContainerRun:
    result = CommandResult(("docker",), code, b"", b"", 1.0, 2.0)
    return ContainerRun(name=CONTAINER, result=result, logs=None, stopped=stopped)


@pytest.mark.parametrize(
    ("report", "stopped", "label"),
    [
        (None, None, "leg_no_report:legs_egress_controls.f07:exit_2"),
        (None, STOPPED_REASON, "leg_not_sent:legs_egress_controls.f07:session_stopped"),
        (
            {"stage": "session", "refused": "canary_values_not_distinct"},
            None,
            "leg_refused:legs_egress_controls.f07:session:canary_values_not_distinct",
        ),
        (
            {"stage": "resolve", "error_type": "ImportError", "reason_code": "leg_raised"},
            None,
            "leg_raised:legs_egress_controls.f07:resolve:importerror:leg_raised",
        ),
        (
            {"error_type": "ConnectError", "reason_code": "leg_raised", "stage": "leg"},
            None,
            "leg_raised:legs_egress_controls.f07:leg:connecterror:leg_raised",
        ),
        ({"groups": {}, "refused": "x"}, None, None),
    ],
)
def test_a_leg_that_reports_nothing_usable_is_named_with_why(
    report: dict[str, Any] | None, stopped: str | None, label: str | None
) -> None:
    assert leg_failure("legs_egress_controls.f07", report, _container(stopped=stopped)) == label


# ---------------------------------------------------------------- T3

COMPOSE_RUN_STDERR: Final = (
    b" Network martes_internal Creating \n"
    b" Network martes_internal Created \n"
    b"[+] Running 2/2 \n"
    b" Container " + CONTAINER.encode() + b" Creating \n"
    b" Container " + CONTAINER.encode() + b" Created \n"
)
"""The shapes the S-17 control run saved in every ``*-run-stderr.log`` (130 lines in all)."""


def test_compose_progress_lines_of_this_run_are_attributed_exactly() -> None:
    engine = b'{"schema":"martes.log/1","event":"x"}\n'
    kept, removed = compose_progress(COMPOSE_RUN_STDERR + engine, CONTAINER)
    assert removed == 5
    assert kept == engine


@pytest.mark.parametrize(
    "line",
    [
        b" Container martes-17-p17abcdefghijkl-f37-4 Created ",
        b" Container other-project-qdrant-1 Running ",
        b" Network other_default Created ",
        b" Image martes-engine:m0 Pulling ",
        b"Traceback (most recent call last):",
        b" Container " + CONTAINER.encode() + b" Created and then some",
    ],
)
def test_any_other_line_stays_and_is_judged(line: bytes) -> None:
    kept, removed = compose_progress(COMPOSE_RUN_STDERR + line, CONTAINER)
    assert removed == 5
    assert kept.split(b"\n")[-1] == line


def test_quiet_progress_removes_nothing() -> None:
    engine = b"plain line\n"
    assert compose_progress(engine, CONTAINER) == (engine, 0)


def test_the_container_run_judges_the_stripped_stream() -> None:
    result = CommandResult(("docker",), 0, b"", COMPOSE_RUN_STDERR, 1.0, 2.0)
    run = ContainerRun(name=CONTAINER, result=result, logs=None)
    assert run.compose_lines == 5
    assert run.attached_stderr.strip() == b""


# ---------------------------------------------------------------- T4


def test_the_pt9_writable_root_is_the_engines_only_tmpfs() -> None:
    """The engine container is ``read_only: true`` with one tmpfs, ``/tmp`` (deploy/compose.yaml):
    every directory PT-9's program writes must be under it."""
    service = (MARTES / "deploy" / "compose.yaml").read_text(encoding="utf-8")
    engine = service.split("\n  engine:\n", 1)[1].split("\n  qdrant:\n", 1)[0]
    assert "    read_only: true" in engine.splitlines()
    tmpfs = re.findall(r"^      - (/[^:]+):", engine.split("    tmpfs:\n", 1)[1], re.MULTILINE)
    assert tmpfs[:1] == ["/tmp"]  # noqa: S108 - the container's tmpfs, not a host path
    program = runpy.run_path(str(ENGINE / "prog_pt9_case.py"), run_name="pt9_case")
    assert program["WRITABLE_ROOT"] in tmpfs


def test_the_pt9_credentials_files_land_in_writable_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Emulate the layout: cwd and HOME read-only, only the writable root writable."""
    readonly = tmp_path / "root"
    readonly.mkdir()
    writable = tmp_path / "tmpfs"
    writable.mkdir()
    readonly.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        monkeypatch.chdir(readonly)
        monkeypatch.setenv("HOME", str(readonly))
        program = runpy.run_path(str(ENGINE / "prog_pt9_case.py"), run_name="pt9_case")
        write = program["_write_credentials_files"]
        write.__globals__["WRITABLE_ROOT"] = str(writable)
        assert write("CANARY-pt9tokentokentokentokentoken01") == 2
        files = sorted(writable.rglob("logfire_credentials.json"))
        assert len(files) == 2
        assert all(json.loads(f.read_text())["token"].startswith("CANARY-") for f in files)
        assert Path.cwd().resolve().parent == writable.resolve()
        assert Path(os.environ["HOME"]).resolve().parent == writable.resolve()
    finally:
        readonly.chmod(stat.S_IRWXU)


def test_pt9_preflight_probes_the_writable_root() -> None:
    source = (ENGINE / "prog_pt9_case.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    preflight = next(
        n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "preflight"
    )
    assert "WRITABLE_ROOT" in ast.unparse(preflight)


# ---------------------------------------------------------------- found by the end-to-end run


def test_f07_samples_one_distinct_refused_address_per_network() -> None:
    """``::/96`` and ``::1/128`` both sampled ``::1``: 45 samples, 44 distinct, so F-07 reported
    ``refused_range_admitted`` with every address refused."""
    import ipaddress

    from martes.egress import load_package_policy
    from proving.cases.runner import legs_egress_controls as legs

    package = load_package_policy()
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
        *package.refused.ipv4,
        *package.refused.ipv6,
        *package.refused.embedded_ipv4_forms,
    ]
    samples = legs.range_samples(networks, legs._embedded(package))
    assert len(samples) == len(set(samples))
    for network, sample in zip(networks, samples, strict=False):
        assert ipaddress.ip_address(sample) in network
    assert all(package.refused.refusal_reason(ipaddress.ip_address(s)) for s in samples)


def test_an_engine_program_with_no_result_is_named_with_its_exit_and_type_only() -> None:
    from proving.cases.harness import program_failure

    stderr = (
        b"Traceback (most recent call last):\n"
        b'  File "<string>", line 9, in <module>\n'
        b"martes.config.errors.ConfigLocked: configuration locked: daemon.endpoint (layer x)\n"
    )
    result = CommandResult(("docker",), 1, b"", stderr, 1.0, 2.0)
    run = ContainerRun(name=CONTAINER, result=result, logs=None)
    label = program_failure("prog_n3_case", run)
    assert label == "program_no_result:prog_n3_case:exit_1:configlocked"
    assert "daemon.endpoint" not in str(label)
    quiet = ContainerRun(name=CONTAINER, result=CommandResult(("d",), 3, b"", b"", 1, 2), logs=None)
    assert program_failure("prog_x", quiet) == "program_no_result:prog_x:exit_3"
    stopped = ContainerRun(name=CONTAINER, result=result, logs=None, stopped=STOPPED_REASON)
    assert program_failure("prog_x", stopped) == "program_not_sent:prog_x:session_stopped"
