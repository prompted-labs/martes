"""Offline self-tests for the PT-3 judge and its two engine programs (plan S-13).

The programs are loaded from their files, their network-facing names are replaced by fakes (a
provider client, the zone HTTP client), and ``main`` runs for real, so the ``martes.result/1`` lines
the judge parses are the lines the programs emit through ``emit_result``. The error path runs the
real, unpatched ``OptimadeClient`` under the selftest network guard (the lookup is refused, so the
program must report the named failure). No live call is made.
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import dataclasses
import importlib.util
from collections.abc import AsyncIterator
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from test_cases_engine_controls import make_run

from martes.egress import DependencyUnavailable
from martes.egress.services import OptimadePage
from proving.cases.engine_controls import RunSummary, summarise_run
from proving.cases.m1.reruns import judge_pt3_m1
from proving.cases.outcome import CaseOutcome
from proving.cases.pt3 import (
    PROVIDERS,
    REAL_KEY_LIMB,
    REAL_KEY_NOT_COUNTED,
    UNPAYWALL_ABSENT,
    judge_pt3,
    real_key_limb,
)
from proving.cases.receiver_watch import (
    RECEIVER_SERVICE,
    ReceiverObservation,
    observation_from,
    receiver_ran,
)
from proving.runner.compose import ServiceState
from proving.runner.real_key import RealKeyCount

MARTES = Path(__file__).resolve().parents[4]
ENGINE = MARTES / "tests" / "proving" / "cases" / "engine"
REAL_KEY = "mp-real-" + "r" * 32


def load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ENGINE / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fake_config(tmp_path: Path, *, key: str | None = REAL_KEY) -> SimpleNamespace:
    credentials = SimpleNamespace(get=lambda name: key if name == "MARTES_MP_KEY" else None)
    # The audit key comes from the key file the configuration names (never created here: martes
    # generates it at first use), outside the data directory.
    snapshot = SimpleNamespace(
        text=lambda name: (
            str(tmp_path / "secrets" / "audit.key") if name == "audit.key_file" else ""
        )
    )
    return SimpleNamespace(data_dir=tmp_path / "data", credentials=credentials, snapshot=snapshot)


def run_main(
    module: ModuleType,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    *,
    main_kwargs: dict[str, Any] | None = None,
    **config: Any,
) -> RunSummary:
    module.__dict__["load_config"] = lambda _sources: fake_config(tmp_path, **config)
    asyncio.run(module.main(**(main_kwargs or {})))
    out = capsys.readouterr().out.encode()
    return summarise_run(make_run(stdout=out), None)


class FakeOptimade:
    mode: dict[str, str] = {}

    def __init__(self, *, provider_id: str, base_url: str, policy: Any, audit: Any) -> None:
        self.provider = provider_id

    async def check(self) -> str:
        if self.mode.get(self.provider) == "down":
            raise DependencyUnavailable(f"optimade-{self.provider}", "dependency_server_error")
        return "1.1.0"

    async def structures(self, **kwargs: Any) -> OptimadePage:
        mode = self.mode.get(self.provider, "ok")
        record = {"id": "1", "attributes": {"elements": ["Li", "O"], "nelements": 2}}
        if mode == "wrong":
            record = {"id": "1", "attributes": {"elements": ["Li"], "nelements": 1}}
        data = () if mode == "empty" else (record, record)
        return OptimadePage(
            data=data,
            meta={"api_version": "1.1.0", "provider": {"name": "Fake"}, "data_returned": 7},
        )

    async def aclose(self) -> None:
        return None


class FakeHttp:
    def __init__(self, status: int, headers: dict[str, str] | None = None) -> None:
        self.status, self.headers = status, headers or {}

    async def get(self, path: str, **kwargs: Any) -> Any:
        keyed = "headers" in kwargs and bool(kwargs["headers"])
        status = self.status if not (self.headers and not keyed) else 403
        return SimpleNamespace(status_code=status, headers=self.headers if keyed else {})


def fake_client(status: int, headers: dict[str, str] | None = None) -> Any:
    @contextlib.asynccontextmanager
    async def client(_transport: Any, **_kw: Any) -> AsyncIterator[FakeHttp]:
        yield FakeHttp(status, headers)

    return client


@pytest.fixture
def public_run(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> RunSummary:
    module = load("prog_pt3_public")
    FakeOptimade.mode = {}
    module.__dict__["OptimadeClient"] = FakeOptimade
    module.__dict__["egress_client"] = fake_client(422)
    return run_main(module, tmp_path, capsys)


@pytest.fixture
def public_no_unpaywall(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> RunSummary:
    """The S-67 flag path: the Unpaywall line says ``not_called`` and no client is built."""
    module = load("prog_pt3_public")
    FakeOptimade.mode = {}
    module.__dict__["OptimadeClient"] = FakeOptimade
    module.__dict__["egress_client"] = fake_client(422)
    return run_main(module, tmp_path, capsys, main_kwargs={"skip_unpaywall": True})


def with_fields(
    run: RunSummary, command: str, provider: str | None = None, **changes: Any
) -> RunSummary:
    results = tuple(
        dataclasses.replace(r, fields={**r.fields, **changes})
        if r.command == command and (provider is None or r.fields.get("provider") == provider)
        else r
        for r in run.results
    )
    return dataclasses.replace(run, results=results)


class FakeMp:
    mode = "ok"

    def __init__(self, *, policy: Any, audit: Any, api_key: str) -> None:
        assert api_key == REAL_KEY

    async def summary(self, **kwargs: Any) -> Any:
        data = () if self.mode == "empty" else ({"material_id": "mp-1", "formula_pretty": "Li2O"},)
        return SimpleNamespace(data=data, total_doc=42, api_version="2025.1")

    async def database_version(self) -> str:
        if self.mode == "down":
            raise DependencyUnavailable("materials-project", "dependency_server_error")
        return "2025.06.09"

    async def aclose(self) -> None:
        return None


@pytest.fixture
def mp_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> RunSummary:
    module = load("prog_pt3_materials_project")
    FakeMp.mode = "ok"
    module.__dict__["MaterialsProjectClient"] = FakeMp
    module.__dict__["egress_client"] = fake_client(
        200, {"x-ratelimit-limit": "100", "x-ratelimit-remaining": "99", "set-cookie": "a=b"}
    )
    return run_main(module, tmp_path, capsys)


# ------------------------------------------------------------------------------ programs


def test_programs_compile() -> None:
    for name in ("prog_pt3_public", "prog_pt3_materials_project"):
        compile((ENGINE / f"{name}.py").read_text(encoding="utf-8"), name, "exec")


def test_public_program_emits_one_line_per_provider_and_unpaywall(public_run: RunSummary) -> None:
    assert [r.fields["provider"] for r in public_run.results_of("pt3_optimade")] == list(PROVIDERS)
    unpaywall = public_run.result("pt3_unpaywall")
    assert unpaywall is not None
    assert unpaywall.fields["status"] == 422
    assert unpaywall.fields["requires_contact_address"] == "yes"
    assert unpaywall.fields["contact_address_sent"] is False
    assert public_run.unadmitted == 0


def test_public_program_flag_emits_not_called_and_builds_no_unpaywall_client(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    module = load("prog_pt3_public")
    FakeOptimade.mode = {}
    module.__dict__["OptimadeClient"] = FakeOptimade
    built: list[Any] = []

    @contextlib.asynccontextmanager
    async def forbidden(*_args: Any, **_kwargs: Any) -> AsyncIterator[Any]:
        built.append(True)
        raise AssertionError("the Unpaywall client must not be built")
        yield  # pragma: no cover - unreachable

    module.__dict__["egress_client"] = forbidden
    run = run_main(module, tmp_path, capsys, main_kwargs={"skip_unpaywall": True})
    assert built == []
    assert [r.fields["provider"] for r in run.results_of("pt3_optimade")] == list(PROVIDERS)
    unpaywall = run.result("pt3_unpaywall")
    assert unpaywall is not None
    assert unpaywall.fields["outcome"] == "not_called"
    assert unpaywall.fields["contact_address_sent"] is False
    assert unpaywall.fields["path"] == module.UNPAYWALL_PATH
    assert run.unadmitted == 0


def test_mp_program_reports_names_and_numbers_never_the_key(mp_run: RunSummary) -> None:
    line = mp_run.result("pt3_materials_project")
    assert line is not None
    f = line.fields
    assert f["auth_header_name"] == "x-api-key" and f["real_key_bytes_in_report"] == 0
    assert f["rate_limit_headers"] == "x-ratelimit-limit=100;x-ratelimit-remaining=99"
    assert f["keyed_status"] == 200 and f["keyless_status"] == 403
    assert REAL_KEY not in repr(line.fields)


def test_mp_program_without_a_key_reports_no_credential(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    module = load("prog_pt3_materials_project")
    run = run_main(module, tmp_path, capsys, key=None)
    line = run.result("pt3_materials_project")
    assert line is not None and line.fields["outcome"] == "no_credential"
    out = judge_pt3(None, run)
    assert out.status == "fails" and "materials_project_no_credential" in out.failures


def test_public_program_error_path_names_the_failure_under_the_network_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    module = load("prog_pt3_public")  # real clients: the guard refuses the lookup
    run = run_main(module, tmp_path, capsys)
    first = run.results_of("pt3_optimade")[0].fields
    assert first["outcome"] == "failed" and first["error_type"] == "DependencyUnavailable"
    out = judge_pt3(run, None)
    assert out.status == "fails"
    assert {f"optimade_{p}_dependency_unavailable" for p in PROVIDERS} <= set(out.failures)


# --------------------------------------------------------------------------------- judge


def listing(*states: str) -> ServiceState:
    """A ``service_state`` result: one container per state, with synthetic ids."""
    containers = tuple((f"{i:x}" * 64, state) for i, state in enumerate(states, 10))
    return ServiceState(RECEIVER_SERVICE, containers)


ABSENT: tuple[ReceiverObservation, ReceiverObservation] = (
    observation_from(listing()),
    observation_from(listing("exited")),
)
RUNNING = observation_from(listing("running"))


def clean_count(**over: Any) -> RealKeyCount:
    """A counter result of the S28-02 shape (counts only)."""
    base: dict[str, Any] = {
        "outcome": "counted",
        "matches": 0,
        "frames": 6,
        "files": 3,
        "bytes": 4096,
        "otlp_scanned": False,
        "receiver_ran": False,
        "stderr_bytes": 0,
    }
    base.update(over)
    return RealKeyCount(**base)


def test_holds_with_both_halves_and_a_clean_real_key_count(
    public_run: RunSummary, mp_run: RunSummary
) -> None:
    out = judge_pt3(public_run, mp_run, real_key=clean_count(), receiver=ABSENT)
    assert out.status == "holds", out
    assert out.measures["optimade_cod_grammar"] == "accepted"
    assert out.measures["unpaywall_requires_contact_address"] == "yes"
    assert out.measures["materials_project_auth_header_name"] == "x-api-key"
    assert out.measures["materials_project_database_version"] == "2025.06.09"
    assert out.measures["materials_project_rate_limit_headers"].startswith("x-ratelimit-limit")
    assert out.measures[REAL_KEY_LIMB] == "holds"
    assert out.measures[f"{REAL_KEY_LIMB}.clean"] is True
    assert out.measures[f"{REAL_KEY_LIMB}.receiver_ran"] is False
    assert out.measures[f"{REAL_KEY_LIMB}.receiver_before.state"] == "not_running"
    assert out.measures[f"{REAL_KEY_LIMB}.receiver_after.seen"] == "aaaaaaaaaaaa:exited"


def test_without_a_count_the_case_is_incomplete(public_run: RunSummary, mp_run: RunSummary) -> None:
    out = judge_pt3(public_run, mp_run)
    assert out.status == "incomplete" and not out.passed and not out.failures, out
    assert out.reason is not None and "real_key_byte_count" in out.reason
    assert out.measures[REAL_KEY_LIMB] == "not_run"
    assert out.measures[f"{REAL_KEY_LIMB}.reason"] == REAL_KEY_NOT_COUNTED


@pytest.mark.parametrize(
    ("count", "failure"),
    [
        (clean_count(matches=1), "real_key_on_stream"),
        (clean_count(outcome="credential_absent"), "real_key_count_credential_absent"),
        (clean_count(outcome="credential_is_canary"), "real_key_count_credential_is_canary"),
        (clean_count(outcome="input_malformed"), "real_key_count_input_malformed"),
        (clean_count(frames=0), "real_key_count_vacuous"),
        (clean_count(files=0), "real_key_count_vacuous"),
        (clean_count(receiver_ran=True), "real_key_receiver_not_scanned"),
    ],
)
def test_any_count_other_than_clean_is_not_passed(
    public_run: RunSummary, mp_run: RunSummary, count: RealKeyCount, failure: str
) -> None:
    assert not count.clean
    out = judge_pt3(public_run, mp_run, real_key=count, receiver=ABSENT)
    assert out.status == "fails" and not out.passed and failure in out.failures, out
    assert out.measures[REAL_KEY_LIMB] == "fails"


def test_a_scanned_receiver_that_ran_is_clean_and_a_refused_count_fails(
    public_run: RunSummary, mp_run: RunSummary
) -> None:
    scanned = clean_count(receiver_ran=True, otlp_scanned=True)
    assert judge_pt3(public_run, mp_run, real_key=scanned, receiver=ABSENT).status == "holds"
    refused = judge_pt3(public_run, mp_run, real_key_refused="real_key_result_invalid")
    assert refused.status == "fails" and "real_key_count_refused" in refused.failures
    assert refused.measures[f"{REAL_KEY_LIMB}.refused"] == "real_key_result_invalid"
    failures: list[str] = []
    measures: dict[str, Any] = {}
    real_key_limb(None, failures, measures)
    assert not failures and measures[REAL_KEY_LIMB] == "not_run"


def test_an_absent_materials_project_run_fails_never_skips(public_run: RunSummary) -> None:
    out = judge_pt3(public_run, None)
    assert out.status == "fails" and "materials_project_not_run" in out.failures
    assert judge_pt3(None, None).status == "fails"


def test_never_holds_without_mp_or_public_evidence(
    public_run: RunSummary, mp_run: RunSummary
) -> None:
    assert "materials_project_not_run" in judge_pt3(public_run, None).failures
    assert judge_pt3(None, mp_run).status == "fails"
    empty = dataclasses.replace(public_run, results=())
    out = judge_pt3(empty, mp_run)
    assert out.status == "fails" and "optimade_cod_not_observed" in out.failures
    assert "unpaywall_not_observed" in out.failures


@pytest.mark.parametrize("provider", PROVIDERS)
def test_each_provider_falsifier_fails(
    public_run: RunSummary, mp_run: RunSummary, provider: str
) -> None:
    for changes, failure in (
        ({"results": 0}, f"optimade_{provider}_no_result"),
        ({"all_satisfy_filter": False}, f"optimade_{provider}_records_do_not_satisfy_filter"),
        (
            {"outcome": "failed", "error_type": "DependencyUnavailable"},
            f"optimade_{provider}_dependency_unavailable",
        ),
    ):
        broken = with_fields(public_run, "pt3_optimade", provider, **changes)
        out = judge_pt3(broken, mp_run)
        assert out.status == "fails" and failure in out.failures, (changes, out)


def test_unpaywall_is_recorded_never_judged(public_run: RunSummary, mp_run: RunSummary) -> None:
    ok = with_fields(public_run, "pt3_unpaywall", status=200, requires_contact_address="no")
    out = judge_pt3(ok, mp_run, real_key=clean_count(), receiver=ABSENT)
    assert out.status == "holds" and out.measures["unpaywall_requires_contact_address"] == "no"
    failed = with_fields(public_run, "pt3_unpaywall", outcome="failed")
    assert "unpaywall_not_observed" in judge_pt3(failed, mp_run).failures


@pytest.mark.parametrize(
    ("changes", "failure"),
    [
        ({"results": 0}, "materials_project_no_result"),
        ({"database_version": ""}, "materials_project_database_version_not_recorded"),
        ({"returned_field_names": ""}, "materials_project_returned_field_names_not_recorded"),
        ({"auth_header_name": "authorization"}, "materials_project_header_name_unexpected"),
        ({"headers_outcome": "failed"}, "materials_project_headers_not_recorded"),
        ({"keyed_status": 500}, "materials_project_keyed_request_not_200"),
        ({"real_key_bytes_in_report": 2}, "real_key_in_report"),
        (
            {"outcome": "failed", "error_type": "DependencyAuthFailed"},
            "materials_project_dependency_auth_failed",
        ),
    ],
)
def test_each_mp_falsifier_fails(
    public_run: RunSummary, mp_run: RunSummary, changes: dict[str, Any], failure: str
) -> None:
    out = judge_pt3(public_run, with_fields(mp_run, "pt3_materials_project", **changes))
    assert out.status == "fails" and failure in out.failures, out


def test_stream_falsifiers(public_run: RunSummary, mp_run: RunSummary) -> None:
    dirty = dataclasses.replace(mp_run, canary_hits=1, unadmitted=2)
    failures = judge_pt3(public_run, dirty).failures
    assert "canary_byte_on_stream" in failures and "line_outside_martes_log" in failures


# ------------------------------------------------------------- S-67 M1 status table


def _m0_with_real_key(public: RunSummary, mp: RunSummary) -> CaseOutcome:
    """The M0 judge over the S-67 flag path, with the real-key limb run and clean.

    The M0 judge still fails on ``unpaywall_not_observed`` for a ``not_called`` line (its own
    M0 rule, unchanged); the M1 judge re-reads the recorded outcome and tolerates that label
    only alongside the positive ``not_called`` marker.
    """
    return judge_pt3(public, mp, real_key=clean_count(), receiver=ABSENT)


def test_the_m1_judge_holds_on_the_four_row_table(
    public_no_unpaywall: RunSummary, mp_run: RunSummary
) -> None:
    m0 = _m0_with_real_key(public_no_unpaywall, mp_run)
    assert m0.status == "fails" and m0.failures == ("unpaywall_not_observed",)
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "holds" and not out.failures, out
    assert out.measures["statuses"] == {
        "materials_project": "ok",
        "alexandria": "ok",
        "cod": "ok",
        "oqmd": "ok",
    }
    assert set(out.measures["statuses"]) == {"materials_project", *PROVIDERS}
    assert out.measures["status_reasons"] == {}


def test_the_m1_judge_holds_oqmd_failed(
    public_no_unpaywall: RunSummary, mp_run: RunSummary
) -> None:
    broken = with_fields(
        public_no_unpaywall,
        "pt3_optimade",
        "oqmd",
        outcome="failed",
        error_type="DependencyUnavailable",
    )
    m0 = _m0_with_real_key(broken, mp_run)
    assert "optimade_oqmd_dependency_unavailable" in m0.failures
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "holds" and not out.failures, out
    assert out.measures["statuses"]["oqmd"] == "failed"
    assert out.measures["status_reasons"]["oqmd"] == "optimade_oqmd_dependency_unavailable"


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        (
            {"outcome": "failed", "error_type": "DependencyUnavailable"},
            "optimade_alexandria_dependency_unavailable",
        ),
        ({"results": 0, "all_satisfy_filter": False}, "optimade_alexandria_no_result"),
    ],
)
def test_the_m1_judge_holds_a_non_oqmd_provider_optional_unavailable(
    public_no_unpaywall: RunSummary,
    mp_run: RunSummary,
    changes: dict[str, Any],
    reason: str,
) -> None:
    broken = with_fields(public_no_unpaywall, "pt3_optimade", "alexandria", **changes)
    m0 = _m0_with_real_key(broken, mp_run)
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "holds" and not out.failures, out
    assert out.measures["statuses"]["alexandria"] == "optional-unavailable"
    assert out.measures["status_reasons"]["alexandria"] == reason


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        (
            {"outcome": "failed", "error_type": "DependencyUnavailable"},
            "materials_project_dependency_unavailable",
        ),
        ({"results": 0}, "materials_project_no_result"),
    ],
)
def test_the_m1_judge_records_materials_project_failed(
    public_no_unpaywall: RunSummary,
    mp_run: RunSummary,
    changes: dict[str, Any],
    reason: str,
) -> None:
    broken = with_fields(mp_run, "pt3_materials_project", **changes)
    m0 = _m0_with_real_key(public_no_unpaywall, broken)
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "holds" and not out.failures, out
    assert out.measures["statuses"]["materials_project"] == "failed"
    assert out.measures["status_reasons"]["materials_project"] == reason


def test_the_m1_judge_fails_on_materials_project_no_credential(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], public_no_unpaywall: RunSummary
) -> None:
    no_credential = run_main(load("prog_pt3_materials_project"), tmp_path, capsys, key=None)
    m0 = _m0_with_real_key(public_no_unpaywall, no_credential)
    assert "materials_project_no_credential" in m0.failures
    assert m0.measures["materials_project_outcome"] == "no_credential"
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "fails"
    assert "materials_project_no_credential" in out.failures
    assert "materials_project" not in out.measures["statuses"]


def test_the_m1_judge_fails_when_unpaywall_was_answered(
    public_run: RunSummary, mp_run: RunSummary
) -> None:
    m0 = _m0_with_real_key(public_run, mp_run)
    assert m0.status == "holds" and m0.measures["unpaywall_outcome"] == "answered"
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "fails" and "pt3_unpaywall_called" in out.failures


def test_the_m1_judge_fails_when_the_unpaywall_line_is_absent(
    public_no_unpaywall: RunSummary, mp_run: RunSummary
) -> None:
    without = dataclasses.replace(
        public_no_unpaywall,
        results=tuple(r for r in public_no_unpaywall.results if r.command != "pt3_unpaywall"),
    )
    m0 = _m0_with_real_key(without, mp_run)
    assert m0.measures["unpaywall_outcome"] == UNPAYWALL_ABSENT
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "fails"
    assert "pt3_unpaywall_not_recorded" in out.failures
    assert "unpaywall_not_observed" in out.failures
    assert "pt3_unpaywall_called" not in out.failures
    held = _m0_with_real_key(public_no_unpaywall, mp_run)
    stripped = dataclasses.replace(
        held,
        measures={k: v for k, v in held.measures.items() if k != "unpaywall_outcome"},
    )
    missing = judge_pt3_m1("S-67.pt3", stripped)
    assert "pt3_unpaywall_not_recorded" in missing.failures


def test_the_m1_judge_fails_on_a_missing_provider_row(
    public_no_unpaywall: RunSummary, mp_run: RunSummary
) -> None:
    def without(provider: str) -> RunSummary:
        return dataclasses.replace(
            public_no_unpaywall,
            results=tuple(
                r
                for r in public_no_unpaywall.results
                if not (r.command == "pt3_optimade" and r.fields.get("provider") == provider)
            ),
        )

    cod = judge_pt3_m1("S-67.pt3", _m0_with_real_key(without("cod"), mp_run))
    assert cod.status == "fails" and "pt3_cod_no_status" in cod.failures
    oqmd = judge_pt3_m1("S-67.pt3", _m0_with_real_key(without("oqmd"), mp_run))
    assert oqmd.status == "fails" and "pt3_oqmd_not_reobserved" in oqmd.failures


def test_the_m1_judge_fails_on_a_grammar_violation(
    public_no_unpaywall: RunSummary, mp_run: RunSummary
) -> None:
    broken = with_fields(public_no_unpaywall, "pt3_optimade", "cod", all_satisfy_filter=False)
    m0 = _m0_with_real_key(broken, mp_run)
    assert "optimade_cod_records_do_not_satisfy_filter" in m0.failures
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "fails"
    assert "pt3_cod_records_do_not_satisfy_filter" in out.failures


def test_the_m1_judge_fails_when_the_real_key_limb_did_not_run(
    public_no_unpaywall: RunSummary, mp_run: RunSummary
) -> None:
    m0 = judge_pt3(public_no_unpaywall, mp_run)
    assert m0.measures[REAL_KEY_LIMB] == "not_run"
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "fails" and "pt3_real_key_not_run" in out.failures


def test_the_m1_judge_fails_on_a_canary_or_unadmitted_line(
    public_no_unpaywall: RunSummary, mp_run: RunSummary
) -> None:
    dirty = dataclasses.replace(public_no_unpaywall, canary_hits=1, unadmitted=2)
    m0 = _m0_with_real_key(dirty, mp_run)
    out = judge_pt3_m1("S-67.pt3", m0)
    assert out.status == "fails"
    assert {"canary_byte_on_stream", "line_outside_martes_log"} <= set(out.failures)


# ------------------------------------------------------------------------ secrets file


LIVE = MARTES / "tests" / "live"
M1_LIVE = MARTES / "tests" / "proving" / "cases" / "m1" / "test_live_m1.py"
SECRETS_FILE_CASES = {"test_live_pt3.py", "test_live_doctor.py"}


def test_only_the_pt3_and_doctor_cases_ask_for_the_secrets_file() -> None:
    users = {p.name for p in LIVE.glob("test_live_*.py") if "secrets_file" in p.read_text()}
    assert users == SECRETS_FILE_CASES
    assert "secrets_file" not in (LIVE / "test_live_pt0.py").read_text()


def test_the_real_key_legs_count_on_a_secrets_file_launcher_with_the_receiver_recorded() -> None:
    for name in SECRETS_FILE_CASES:
        text = (LIVE / name).read_text()
        assert "receiver_ran=False" not in text and "receiver_ran=True" not in text, name
        assert text.count("h.observe_receiver(launcher)") == 2, name
        assert text.count("receiver_ran=receiver_ran(receiver_before, receiver_after)") == 1, name
        assert "receiver=(receiver_before, receiver_after)," in text, name
        assert "real_key_count=None" not in text, name


def _function_source(path: Path, name: str) -> str:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    node = next(
        (node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name),
        None,
    )
    assert node is not None, f"{path}: {name} missing"
    segment = ast.get_source_segment(source, node)
    assert segment is not None
    return segment


def test_the_m1_s67_case_runs_the_real_key_legs_with_both_receiver_looks() -> None:
    text = _function_source(M1_LIVE, "test_s67_pt3")
    assert "receiver_ran=False" not in text and "receiver_ran=True" not in text
    assert text.count("h.observe_receiver(launcher)") == 2
    assert text.count("receiver_ran=receiver_ran(receiver_before, receiver_after)") == 1
    assert "receiver=(receiver_before, receiver_after)," in text
    assert "real_key=count" in text and "real_key_refused=refused" in text
    assert "real_key=None" not in text
    assert "real_key_limb" not in text
    assert '"--no-unpaywall"' in text


# ------------------------------------------------------------ S28-02 (R1-02): receiver looks


@pytest.mark.parametrize(
    ("states", "state"),
    [
        ((), "not_running"),
        (("exited", "dead"), "not_running"),
        (("running",), "running"),
        (("exited", "restarting"), "running"),
        (("paused",), "running"),
        (("created",), "not_running"),
        (("removing",), "not_running"),
    ],
)
def test_a_listing_reads_as_the_runner_running_property(
    states: tuple[str, ...], state: str
) -> None:
    seen = observation_from(listing(*states))
    assert seen.state == state and seen.reason is None
    assert (state == "running") is listing(*states).running
    assert [status for _, status in seen.seen] == list(states)
    assert all(len(ident) == 12 for ident, _ in seen.seen)


def test_a_refused_listing_is_unobservable_and_only_two_absent_looks_say_not_run() -> None:
    refused = observation_from(refused="service_state_unreadable")
    assert refused.state == "unobservable" and refused.reason == "service_state_unreadable"
    assert observation_from().state == "unobservable"
    assert receiver_ran(*ABSENT) is False
    pairs = ((ABSENT[0], RUNNING), (RUNNING, ABSENT[1]), (refused, ABSENT[1]), (ABSENT[0], refused))
    for pair in pairs:
        assert receiver_ran(*pair) is True


@pytest.mark.parametrize(
    ("looks", "reason"),
    [
        ((RUNNING, ABSENT[1]), "receiver_running_before"),
        ((ABSENT[0], RUNNING), "receiver_running_after"),
        (
            (observation_from(refused="service_state_unreadable"), ABSENT[1]),
            "receiver_unobservable_before: service_state_unreadable",
        ),
        (
            (ABSENT[0], observation_from(refused="runner_refused")),
            "receiver_unobservable_after: runner_refused",
        ),
        ((None, None), "receiver_unobserved_before"),
    ],
)
def test_a_running_or_unobservable_receiver_is_never_a_pass(
    public_run: RunSummary,
    mp_run: RunSummary,
    looks: tuple[ReceiverObservation | None, ReceiverObservation | None],
    reason: str,
) -> None:
    ran = not all(seen is not None and seen.state == "not_running" for seen in looks)
    out = judge_pt3(public_run, mp_run, real_key=clean_count(receiver_ran=ran), receiver=looks)
    assert out.status == "incomplete" and not out.passed and not out.failures, out
    assert out.measures[REAL_KEY_LIMB] == "not_run"
    assert out.measures[f"{REAL_KEY_LIMB}.reason"] == reason
    assert out.reason is not None and reason in out.reason
    # what was seen is recorded: names and states only
    states = {out.measures[f"{REAL_KEY_LIMB}.receiver_{w}.state"] for w in ("before", "after")}
    assert states <= {"not_running", "running", "unobservable", "not_observed"}


def test_a_key_match_fails_even_when_a_receiver_was_running(
    public_run: RunSummary, mp_run: RunSummary
) -> None:
    out = judge_pt3(
        public_run,
        mp_run,
        real_key=clean_count(matches=2, receiver_ran=True),
        receiver=(RUNNING, RUNNING),
    )
    assert out.status == "fails" and "real_key_on_stream" in out.failures
    assert out.measures[f"{REAL_KEY_LIMB}.receiver_before.seen"] == "aaaaaaaaaaaa:running"
