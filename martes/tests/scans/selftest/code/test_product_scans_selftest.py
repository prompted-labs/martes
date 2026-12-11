"""Self-tests for the product-code scans.

Each scan is proven two ways on fixture trees: it fires, with exact rule and count, on a planted
violation, and it stays silent on a clean tree that exercises the allowances the design declares.
Fixtures live as ``*.fx`` files (never parsed, linted or collected); the suffix is stripped when
the tree is materialised. Credential-shaped values are substituted at runtime, so no such literal
sits on disk. These tests say nothing about whether the real product tree passes (the review
records that).
"""

from __future__ import annotations

import ast
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
SCANS_PY = HERE.parents[1] / "code" / "product_scans.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("martes_product_scans", SCANS_PY)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["martes_product_scans"] = module
    spec.loader.exec_module(module)
    return module


ps: Any = _load()

# Runtime-assembled credential-shaped values (fakes; never real).
SUBSTITUTIONS = {
    "@SK@": "sk-" + "Ab3Zk9Qw" * 4,
    "@GH@": "ghp_" + "a1B2c3D4e5" * 4,
    "@PEM@": "-----BEGIN " + "RSA PRIVATE KEY" + "-----",
    "@JWT@": "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY" + "." + "abcDEF123456xyz",
    "@BEARER@": "Bearer " + "Zx9Qm4" * 6,
    "@CANARY@": "CANARY-" + "q7Lm2Vx9" * 5,
    "@HIGHENT@": "Zk3-q9LmX2vB7nRt4Yh8Wc6PdJf",
}
LEAK_MARKERS = [*SUBSTITUTIONS.values(), "LEAKMARK_7f3a", "ENVMARK_9d2c"]

P = "src/martes"

# scan id -> {(rule, path relative to martes/): count} planted in the violation tree.
EXPECTED: dict[str, dict[tuple[str, str], int]] = {
    "CS-MOCK": {
        ("mock-or-test-import", f"{P}/llm/client.py"): 3,
        ("mock-name", f"{P}/llm/client.py"): 1,
        ("fake-definition", f"{P}/llm/client.py"): 2,
        ("test-switch", f"{P}/llm/client.py"): 2,
    },
    "CS-PLACEHOLDER": {
        ("placeholder-body", f"{P}/evidence/store.py"): 4,
        ("not-implemented-raise", f"{P}/evidence/store.py"): 1,
        ("placeholder-return", f"{P}/evidence/store.py"): 1,
        ("placeholder-marker", f"{P}/evidence/store.py"): 1,
        ("placeholder-body", f"{P}/evidence/hooks.py"): 3,
    },
    "CS-REPLAY": {
        ("replay-import", f"{P}/ingest/fetch.py"): 2,
        ("replay-name", f"{P}/ingest/fetch.py"): 2,
        ("replay-path", f"{P}/ingest/fetch.py"): 1,
    },
    "CS-P1": {
        ("imports-tests", f"{P}/evidence/loader.py"): 3,
        ("tests-path", f"{P}/evidence/loader.py"): 2,
    },
    "CS-P2": {
        ("fetch-run-id-literal", f"{P}/evidence/records.py"): 3,
        ("literal-db-id", f"{P}/evidence/records.py"): 1,
    },
    "CS-P3": {
        ("unsafe-deserialiser-import", f"{P}/sources/mp.py"): 1,
        ("stored-bytes-to-response", f"{P}/sources/mp.py"): 1,
    },
    "CS-HTTP": {
        ("network-import", f"{P}/llm/provider.py"): 5,
        ("server-import", f"{P}/llm/provider.py"): 1,
        ("provider-sdk-import", f"{P}/llm/provider.py"): 1,
        ("dynamic-import-banned", f"{P}/llm/provider.py"): 1,
        ("dynamic-import-nonliteral", f"{P}/llm/provider.py"): 1,
        ("socket-call", f"{P}/llm/provider.py"): 1,
        ("provider-client-without-http-client", f"{P}/llm/provider.py"): 1,
        ("subprocess-network-tool", f"{P}/llm/provider.py"): 1,
        # S14 retarget: the Qdrant client's scope moved from ``claims`` to ``vector``, so the
        # claims-negative is a planted import (the clean tree exercises the ``vector`` allowance).
        ("network-import", f"{P}/claims/store.py"): 1,
    },
    "CS-DAEMONFILES": {("daemon-path", f"{P}/llm/models.py"): 2},
    "CS-LOGGING": {
        ("logging-or-tracing-import", f"{P}/ingest/run.py"): 1,
        ("standard-stream-import", f"{P}/ingest/run.py"): 1,
        ("logging-setup-name", f"{P}/ingest/run.py"): 2,
        ("print-to-stdout", f"{P}/ingest/run.py"): 1,
        ("standard-stream-reference", f"{P}/ingest/run.py"): 2,
        ("fd-write", f"{P}/ingest/run.py"): 1,
        ("excepthook-assign", f"{P}/ingest/run.py"): 1,
    },
    "CS-OTELLOG": {
        ("otel-logs-import", f"{P}/obs/telemetry.py"): 3,
        ("otel-logs-name", f"{P}/obs/telemetry.py"): 3,
        ("instrument-print", f"{P}/obs/telemetry.py"): 2,
        ("log-record-processors-nonempty", f"{P}/obs/telemetry.py"): 2,
        ("log-record-processors-reference", f"{P}/obs/telemetry.py"): 1,
    },
    "CS-CRED": {
        ("private-key-block", f"{P}/config/defaults.py"): 1,
        ("provider-token", f"{P}/config/defaults.py"): 3,
        ("bearer-literal", f"{P}/config/defaults.py"): 1,
        ("canary-value", f"{P}/config/defaults.py"): 1,
        ("credential-literal", f"{P}/config/defaults.py"): 1,
        ("env-or-key-file-in-product-tree", f"{P}/config/service.env"): 1,
        ("provider-token", f"{P}/policy_data/private_data_detectors.json"): 1,
    },
    "CS-PASS": {
        ("pass-construction", f"{P}/evidence/gate.py"): 4,
        ("pass-construction", f"{P}/cli/other.py"): 1,
        ("pass-subclass", f"{P}/evidence/gate.py"): 1,
    },
    "CS-DAEMONZONE": {
        ("daemon-zone-reference", f"{P}/evidence/zone.py"): 3,
        ("daemon-zone-string", f"{P}/evidence/zone.py"): 1,
        ("daemon-private-client", f"{P}/evidence/zone.py"): 2,
        ("daemon-private-client", f"{P}/ingest/other.py"): 1,
        ("systemone-route-reference", f"{P}/evidence/second.py"): 2,
        ("systemone-route-string", f"{P}/evidence/second.py"): 1,
        ("systemone-route-reference", f"{P}/ingest/route.py"): 2,
        ("systemone-route-string", f"{P}/ingest/route.py"): 1,
        # S-50r addendum plants (the review's RC-3 hole shapes, scan_holes.txt): the route
        # literal assembled from constants, and the route symbol looked up by an assembled name.
        ("systemone-route-string", f"{P}/evidence/route_concat.py"): 1,
        ("systemone-route-reference", f"{P}/evidence/route_getattr_concat.py"): 1,
    },
    "CS-GATEPASS": {
        ("issuer-construction", f"{P}/evidence/mint.py"): 1,
        ("gate-pass-construction", f"{P}/evidence/mint.py"): 2,
        ("indirect-construction", f"{P}/evidence/mint.py"): 2,
        ("mint-import", f"{P}/evidence/mint.py"): 1,
        ("mint-reference", f"{P}/evidence/mint.py"): 2,
        ("gate-pass-subclass", f"{P}/evidence/mint.py"): 1,
        ("gate-pass-lookup", f"{P}/evidence/mint.py"): 2,
        ("gate-pass-construction", f"{P}/policy/gate.py"): 1,
        ("issuer-construction", f"{P}/llm/other.py"): 1,
        ("reply-mint-import", f"{P}/evidence/mint.py"): 1,
        ("reply-mint-construction", f"{P}/evidence/mint.py"): 3,
        ("reply-mint-string", f"{P}/evidence/mint.py"): 1,
        # S-50r addendum plant (the review's RC-3 hole shape, scan_holes.txt): the mint
        # reached by an assembled name.
        ("reply-mint-construction", f"{P}/evidence/mint_getattr_concat.py"): 1,
    },
    "CS-REQUESTSURFACES": {
        ("images-surface", f"{P}/egress/chat.py"): 1,
        ("retired-request-key", f"{P}/egress/chat.py"): 5,
        ("images-surface", f"{P}/evidence/img.py"): 2,
    },
    "CS-PASSIMMUTABLE": {
        ("pass-class-dict", f"{P}/egress/passes.py"): 1,
        ("pass-class-mutable", f"{P}/egress/passes.py"): 1,
        ("pass-class-mutable", f"{P}/llm/gate.py"): 1,
        ("pass-attr-write", f"{P}/llm/gate.py"): 1,
    },
    "CS-CLASSIFIEDFIRST": {("stages-before-gate", f"{P}/orchestrate/triage.py"): 1},
    "CS-RANKPURE": {
        ("impure-import", f"{P}/rank/ranker.py"): 4,
        ("effectful-martes-import", f"{P}/rank/ranker.py"): 2,
        ("impure-call", f"{P}/rank/ranker.py"): 3,
        ("mutable-state", f"{P}/rank/ranker.py"): 2,
    },
    "CS-TLS": {
        ("check-hostname-false", f"{P}/egress/t.py"): 1,
        ("tls-unsafe-name", f"{P}/egress/t.py"): 1,
        ("verify-false", f"{P}/egress/t.py"): 1,
        ("verify-false", "tests/unit/t.py"): 1,
        ("tls-config-off", f"{P}/config/net.toml"): 1,
        ("tls-config-off", "tests/unit/net.yaml"): 1,
    },
    "CS-DEGRADED": {
        ("degraded-classifier-reference", f"{P}/evidence/reach.py"): 4,
        ("dynamic-egress-access", f"{P}/evidence/reach.py"): 1,
        ("degraded-field-read", f"{P}/cli/zz_bypass.py"): 1,
        ("probe-reference", f"{P}/cli/zz_bypass.py"): 2,
        ("degraded-surface-string", f"{P}/cli/zz_bypass.py"): 2,
        ("dynamic-egress-access", f"{P}/ingest/dynamic.py"): 3,
        ("degraded-classifier-string", f"{P}/evidence/reach.py"): 2,
        ("degraded-classifier-star-import", f"{P}/ingest/star.py"): 1,
        ("degraded-classifier-call-site", f"{P}/cli/doctor.py"): 1,
        ("degraded-classifier-call-site", f"{P}/egress/services.py"): 1,
        ("degraded-classifier-call-site", f"{P}/egress/__init__.py"): 1,
    },
    "CS-DEGRADED-IMPORT": {
        ("degraded-import-not-admitted", f"{P}/evidence/imp.py"): 3,
        ("degraded-star-import", f"{P}/ingest/star.py"): 1,
        ("degraded-import-not-admitted", f"{P}/cli/doctor.py"): 1,
        ("degraded-import-not-admitted", f"{P}/egress/__init__.py"): 1,
    },
    "CS-TESTKIND": {
        ("test-kind-string", f"{P}/audit/writer.py"): 1,
        ("test-kind-string", f"{P}/evidence/hook_use.py"): 2,
        ("extension-hook-outside-audit", f"{P}/evidence/hook_use.py"): 3,
        ("extension-hook-string", f"{P}/evidence/stringly.py"): 1,
        ("assembled-string", f"{P}/evidence/stringly.py"): 4,
    },
    "CS-PARSE": {("unparseable-python", f"{P}/evidence/broken.py"): 1},
    # M3 graph rules (plan S14). Each tree plants the violation its rule names and nothing else.
    "CS-TEMPLATE": {
        ("assembled-query-text", f"{P}/graph/stage.py"): 1,
        ("assembled-query-text", f"{P}/graph/store.py"): 1,
        ("update-text-unvalidated", f"{P}/graph/store.py"): 1,
        ("store-opened-elsewhere", f"{P}/graph/open.py"): 1,
    },
    "CS-EVALTREE": {("eval-tree-path", f"{P}/agents/ingestion/loader.py"): 2},
    "CS-AGENTCONSTRUCT": {
        ("agent-construction-outside-helper", f"{P}/agents/ingestion/other.py"): 1,
        ("agent-tools-unverified", f"{P}/agents/ingestion/__init__.py"): 1,
    },
    "CS-COUNTERLITERAL": {
        ("counter-literal-unregistered", f"{P}/graph/stage.py"): 1,
        ("counter-argument-computed", f"{P}/graph/stage.py"): 1,
    },
}


# Env-style files are generated at test time, never committed under a name the DoD 0 rule flags.
GENERATED = {
    "CS-CRED": [("martes/src/martes/config/service.env", "ENVMARK_9d2c=1\n")],
}


def materialise(case: str, kind: str, dest: Path) -> Path:
    """Copy fixture ``case/kind`` into ``dest``, stripping ``.fx`` and substituting values."""
    source = FIXTURES / case / kind
    for fx in sorted(p for p in source.rglob("*") if p.is_file()):
        rel = fx.relative_to(source)
        target = dest / rel.with_name(rel.name.removesuffix(".fx"))
        target.parent.mkdir(parents=True, exist_ok=True)
        text = fx.read_text(encoding="utf-8")
        for key, value in SUBSTITUTIONS.items():
            text = text.replace(key, value)
        target.write_text(text, encoding="utf-8")
    if kind == "violation":
        for rel_path, text in GENERATED.get(case, []):
            generated = dest / rel_path
            generated.parent.mkdir(parents=True, exist_ok=True)
            generated.write_text(text, encoding="utf-8")
    return dest / "martes"


def run_one(scan_id: str, martes_root: Path) -> dict[tuple[str, str], int]:
    tree = ps.ProductTree(martes_root)
    [result] = ps.run_scans(tree, [scan_id])
    return {(f.rule, f.path): f.count for f in result.findings}


# --- coverage of the registry -------------------------------------------------------------------


def test_every_registered_scan_has_a_planted_violation_case() -> None:
    dynamic = {"CS-GITLOG"}  # exercised below on throwaway git repositories
    assert set(ps.SCANS) == set(EXPECTED) | dynamic


@pytest.mark.parametrize("scan_id", sorted(EXPECTED))
def test_fixture_cases_exist_for_each_scan(scan_id: str) -> None:
    assert (FIXTURES / scan_id / "violation").is_dir()
    assert (FIXTURES / scan_id / "clean").is_dir()


# --- each scan fires on its planted violation and passes a clean tree -----------------------------


@pytest.mark.parametrize("scan_id", sorted(EXPECTED))
def test_scan_fires_on_planted_violation_with_exact_counts(scan_id: str, tmp_path: Path) -> None:
    root = materialise(scan_id, "violation", tmp_path)
    assert run_one(scan_id, root) == EXPECTED[scan_id]


@pytest.mark.parametrize("scan_id", sorted(EXPECTED))
def test_scan_passes_a_clean_tree(scan_id: str, tmp_path: Path) -> None:
    root = materialise(scan_id, "clean", tmp_path)
    assert run_one(scan_id, root) == {}


# --- reporting contract (C5): path and count only; env-style files never opened -----------------


def test_report_never_contains_matched_content(tmp_path: Path) -> None:
    rendered: list[str] = []
    for index, scan_id in enumerate(sorted(EXPECTED)):
        root = materialise(scan_id, "violation", tmp_path / f"v{index}")
        tree = ps.ProductTree(root)
        rendered.append(ps.render(ps.run_scans(tree, [scan_id]), tree))
    text = "\n".join(rendered)
    assert "count=" in text
    for marker in LEAK_MARKERS:
        assert marker not in text


def test_finding_type_has_no_field_that_can_hold_content() -> None:
    assert set(ps.Finding.__dataclass_fields__) == {"scan", "rule", "path", "count"}


def test_env_style_and_key_files_are_never_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = materialise("CS-CRED", "violation", tmp_path)
    (root / "src" / "martes" / "config" / "id_ed25519").write_text("KEYMARK_1b7e", encoding="utf-8")
    opened: list[str] = []
    real_read_text, real_read_bytes, real_open = Path.read_text, Path.read_bytes, Path.open

    def spy_text(self: Path, *args: Any, **kwargs: Any) -> str:
        opened.append(self.name)
        return real_read_text(self, *args, **kwargs)

    def spy_bytes(self: Path, *args: Any, **kwargs: Any) -> bytes:
        opened.append(self.name)
        return real_read_bytes(self, *args, **kwargs)

    def spy_open(self: Path, *args: Any, **kwargs: Any) -> Any:
        opened.append(self.name)
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", spy_text)
    monkeypatch.setattr(Path, "read_bytes", spy_bytes)
    monkeypatch.setattr(Path, "open", spy_open)
    tree = ps.ProductTree(root)
    results = ps.run_scans(tree, [i for i in ps.SCANS if i != "CS-GITLOG"])
    text = ps.render(results, tree)
    assert opened, "the spy saw no reads at all"
    assert "service.env" not in opened
    assert "id_ed25519" not in opened
    assert sorted(Path(p).name for p in tree.sensitive) == ["id_ed25519", "service.env"]
    assert "KEYMARK_1b7e" not in text and "ENVMARK_9d2c" not in text
    # They are listed by name, and counted as findings inside the product tree.
    assert "not opened (by name): src/martes/config/service.env" in text


def test_sensitive_name_classifier() -> None:
    for name in (".env", ".env.local", "site.env", "a.pem", "x.key", "id_rsa", "id_ed25519.pub"):
        assert ps.is_sensitive_name(name), name
    for name in ("environment.py", "keys.py", "env.py", "config.toml", "monkey.py"):
        assert not ps.is_sensitive_name(name), name


# --- the runner -----------------------------------------------------------------------------------


def test_cli_exit_codes_and_list(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    dirty = materialise("CS-HTTP", "violation", tmp_path / "dirty")
    clean = materialise("CS-HTTP", "clean", tmp_path / "clean")
    assert ps.main(["--martes-root", str(dirty), "--scan", "CS-HTTP"]) == 1
    assert ps.main(["--martes-root", str(clean), "--scan", "CS-HTTP"]) == 0
    capsys.readouterr()
    assert ps.main(["--list"]) == 0
    listing = capsys.readouterr().out
    assert all(scan_id in listing for scan_id in ps.SCANS)


# --- r13's twelve bypass attempts against CS-DEGRADED (the change record) ---------------------
# The bodies (fixtures/R13-bypass) are those of the review's r13 ``bypass.py``; each goes in
# ``cli/zz_bypass.py`` of an otherwise clean tree (the last case appends a second function to
# ``cli/doctor.py``).

R13_FIXTURES = FIXTURES / "R13-bypass"
R13_CASES = sorted(p.name.removesuffix(".py.fx") for p in R13_FIXTURES.glob("*.py.fx"))
R13_DOCTOR_CASE = "doctor_other_function"  # appends a second function to cli/doctor.py

# The three the r13 scan missed, and the rule that now catches each.
R13_FORMERLY_MISSED = {
    "getattr_reversed": "dynamic-egress-access",
    "probe_degraded_field": "degraded-field-read",
    "vars_lookup_fstring": "dynamic-egress-access",
}


def r13_findings(case: str, tmp_path: Path) -> set[str]:
    root = materialise("CS-DEGRADED", "clean", tmp_path)
    if case == R13_DOCTOR_CASE:
        doctor = root / "src" / "martes" / "cli" / "doctor.py"
        doctor.write_text(
            doctor.read_text(encoding="utf-8") + "\n\ndef _extra(error, client):\n"
            "    return info_probe_degraded(error, service=client.service_id)\n",
            encoding="utf-8",
        )
    else:
        body = (R13_FIXTURES / f"{case}.py.fx").read_text(encoding="utf-8")
        (root / "src" / "martes" / "cli" / "zz_bypass.py").write_text(body, encoding="utf-8")
    tree = ps.ProductTree(root)
    results = ps.run_scans(tree, ["CS-DEGRADED", "CS-DEGRADED-IMPORT"])
    return {f.rule for r in results for f in r.findings}


def test_r13_has_all_twelve_attempts() -> None:
    assert len(R13_CASES) == 11  # eleven file bodies plus the doctor-second-function case


def test_r13_clean_tree_has_no_findings(tmp_path: Path) -> None:
    root = materialise("CS-DEGRADED", "clean", tmp_path)
    results = ps.run_scans(ps.ProductTree(root), ["CS-DEGRADED", "CS-DEGRADED-IMPORT"])
    assert [f for r in results for f in r.findings] == []


@pytest.mark.parametrize("case", [*R13_CASES, R13_DOCTOR_CASE])
def test_r13_bypass_attempt_is_caught(case: str, tmp_path: Path) -> None:
    rules = r13_findings(case, tmp_path)
    assert rules, f"{case} was not caught"
    if case in R13_FORMERLY_MISSED:
        assert R13_FORMERLY_MISSED[case] in rules


# --- the test-kind fence stays complete ---------------------------------------------------------

TESTS_DIR = HERE.parents[2]
FIXTURE_SIDE_DIRS = ("admin", "proving")


def _module_string_constants(tree: ast.Module) -> dict[str, str]:
    out: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign | ast.AnnAssign):
            value = node.value
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                out.update({t.id: value.value for t in targets if isinstance(t, ast.Name)})
    return out


def registered_test_kinds(tests_dir: Path) -> set[str]:
    """Kind names that test code gives to ``KindSpec`` (``KindSpec.of(...)`` or ``KindSpec(...)``).

    An argument that cannot be resolved to a string is itself a failure: fail closed.
    """
    kinds: set[str] = set()
    # The fixture-side registrars live in tests/admin and tests/proving; the unit tests of the
    # registry itself (tests/unit/audit) build throwaway specs on purpose and are not fixtures.
    paths = [p for sub in FIXTURE_SIDE_DIRS for p in sorted((tests_dir / sub).rglob("*.py"))]
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        constants = _module_string_constants(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            is_spec = (isinstance(func, ast.Name) and func.id == "KindSpec") or (
                isinstance(func, ast.Attribute)
                and (
                    (
                        func.attr == "of"
                        and isinstance(func.value, ast.Name)
                        and func.value.id == "KindSpec"
                    )
                    or func.attr == "KindSpec"
                )
            )
            if not is_spec:
                continue
            arg = (
                node.args[0]
                if node.args
                else next((k.value for k in node.keywords if k.arg == "name"), None)
            )
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                kinds.add(arg.value)
            elif isinstance(arg, ast.Name) and arg.id in constants:
                kinds.add(constants[arg.id])
            else:
                pytest.fail(f"{path.name}: a KindSpec kind name cannot be resolved statically")
    return kinds


def test_every_kind_test_code_registers_is_fenced() -> None:
    registered = registered_test_kinds(TESTS_DIR)
    assert registered, "found no registered test kind: the detector is not seeing tests/admin"
    assert registered <= set(ps.TEST_KINDS), sorted(registered - set(ps.TEST_KINDS))


def test_the_detector_sees_an_unfenced_fourth_kind(tmp_path: Path) -> None:
    (tmp_path / "admin").mkdir()
    (tmp_path / "admin" / "record.py").write_text(
        "from martes.audit import KindSpec\n"
        "NEW: str = 'test_tag_something_new'\n"
        "SPEC = KindSpec.of(NEW)\n"
        "OTHER = KindSpec.of('test_tag_created')\n",
        encoding="utf-8",
    )
    found = registered_test_kinds(tmp_path)
    assert found == {"test_tag_something_new", "test_tag_created"}
    assert not found <= set(ps.TEST_KINDS)


def test_the_detector_fails_closed_on_an_unresolvable_kind_name(tmp_path: Path) -> None:
    (tmp_path / "admin").mkdir()
    (tmp_path / "admin" / "x.py").write_text("SPEC = KindSpec.of(make_name())\n", encoding="utf-8")
    with pytest.raises(pytest.fail.Exception):
        registered_test_kinds(tmp_path)


# --- DoD 0: git history, on throwaway repositories ------------------------------------------------

IGNORE = ".claude/\n.env\n.env.*\n*.env\n*.pem\n*.key\n"


@pytest.fixture
def git_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def git(repo: Path, *args: str) -> None:
    exe = shutil.which("git")
    assert exe is not None
    subprocess.run(  # noqa: S603 - throwaway repository, fixed argv
        [
            exe,
            "-c", "user.name=selftest",
            "-c", "user.email=selftest@example.invalid",
            "-c", "commit.gpgsign=false",
            *args,
        ],
        cwd=repo,
        check=True,
        capture_output=True,
    )  # fmt: skip


def make_repo(tmp_path: Path, ignore: str = IGNORE) -> Path:
    repo = tmp_path / "repo"
    (repo / "martes").mkdir(parents=True)
    git(repo, "init", "-q")
    (repo / ".gitignore").write_text(ignore, encoding="utf-8")
    git(repo, "add", ".gitignore")
    git(repo, "commit", "-q", "-m", "chore: exclusions")
    return repo


def add_commit(repo: Path, rel: str, text: str = "x\n", force: bool = False) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    git(repo, "add", *(["-f"] if force else []), rel)
    git(repo, "commit", "-q", "-m", f"add {rel}")


def git_findings(repo: Path) -> dict[tuple[str, str], int]:
    (repo / "martes").mkdir(exist_ok=True)  # git prunes the directory once its files are removed
    return run_one("CS-GITLOG", repo / "martes")


def test_gitlog_clean_repo_passes(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    add_commit(repo, "martes/src/martes/a.py")
    assert git_findings(repo) == {}


def test_gitlog_fires_on_env_file_in_history(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    add_commit(repo, "martes/planted.env", "ENVMARK_9d2c=1\n", force=True)
    git(repo, "rm", "-q", "martes/planted.env")
    git(repo, "commit", "-q", "-m", "remove it again")
    assert git_findings(repo) == {("sensitive-path-in-history", "martes/planted.env"): 1}


def test_gitlog_fires_on_run_config_path_in_history(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    add_commit(repo, ".claude/run-config/write_grants.json", "{}\n", force=True)
    assert git_findings(repo) == {
        ("sensitive-path-in-history", ".claude/run-config/write_grants.json"): 1
    }


def test_gitlog_fires_on_a_second_root_commit(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    git(repo, "checkout", "-q", "--orphan", "other")
    add_commit(repo, "martes/src/martes/a.py")
    assert git_findings(repo) == {("root-commits-not-one", "git:history"): 2}


def test_gitlog_fires_when_first_commit_is_not_exclusions_only(
    git_env: None, tmp_path: Path
) -> None:
    repo = tmp_path / "repo"
    (repo / "martes" / "src").mkdir(parents=True)
    git(repo, "init", "-q")
    (repo / ".gitignore").write_text(IGNORE, encoding="utf-8")
    (repo / "martes" / "src" / "a.py").write_text("x\n", encoding="utf-8")
    git(repo, "add", ".gitignore", "martes/src/a.py")
    git(repo, "commit", "-q", "-m", "everything at once")
    assert git_findings(repo) == {("first-commit-not-exclusions-only", "git:root-commit"): 1}


def test_gitlog_fires_when_exclusions_are_missing(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path, ignore="__pycache__/\n")
    assert git_findings(repo) == {("exclusion-missing", ".gitignore"): 4}


def test_gitlog_fires_on_a_configured_remote(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    git(repo, "remote", "add", "origin", "https://example.invalid/x.git")
    assert git_findings(repo) == {("remote-configured", "git:config"): 1}


def test_gitlog_excuses_only_the_one_historical_fixture_path(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    [historical] = sorted(ps.HISTORICAL_FIXTURE_BLOBS)  # the bound blob is "ENVMARK_9d2c=1\\n"
    add_commit(repo, historical, "ENVMARK_9d2c=1\n", force=True)
    assert git_findings(repo) == {}
    sibling = historical.replace("CS-CRED", "CS-OTHER")
    add_commit(repo, sibling, "ENVMARK_9d2c=1\n", force=True)
    add_commit(repo, "martes/tests/scans/selftest/code/fixtures/x/real.env", "x\n", force=True)
    assert git_findings(repo) == {
        ("sensitive-path-in-history", sibling): 1,
        ("sensitive-path-in-history", "martes/tests/scans/selftest/code/fixtures/x/real.env"): 1,
    }


def test_gitlog_a_second_blob_at_the_excused_path_fires(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    [historical] = sorted(ps.HISTORICAL_FIXTURE_BLOBS)
    add_commit(repo, historical, "ENVMARK_9d2c=1\n", force=True)  # the bound blob: excused
    assert git_findings(repo) == {}
    add_commit(repo, historical, "a different blob\n", force=True)  # same path, other bytes
    assert git_findings(repo) == {("sensitive-path-in-history", historical): 1}


def test_gitlog_other_blob_first_at_the_excused_path_fires(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    [historical] = sorted(ps.HISTORICAL_FIXTURE_BLOBS)
    add_commit(repo, historical, "not the bound content\n", force=True)
    assert git_findings(repo) == {("sensitive-path-in-history", historical): 1}


def test_gitlog_bound_blob_with_its_deletion_is_excused(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    [historical] = sorted(ps.HISTORICAL_FIXTURE_BLOBS)
    add_commit(repo, historical, "ENVMARK_9d2c=1\n", force=True)
    git(repo, "rm", "-q", historical)
    git(repo, "commit", "-q", "-m", "delete the fixture")
    assert git_findings(repo) == {}


def test_bound_blob_id_is_the_hash_of_the_placeholder_marker(tmp_path: Path) -> None:
    exe = shutil.which("git")
    assert exe is not None
    out = (
        subprocess.run(  # noqa: S603 - fixed argv
            [exe, "hash-object", "--stdin"],
            input=b"ENVMARK_9d2c=1\n",
            capture_output=True,
            check=True,
        )
        .stdout.decode()
        .strip()
    )
    assert set(ps.HISTORICAL_FIXTURE_BLOBS.values()) == {out}


def test_no_committed_fixture_name_trips_the_env_rule() -> None:
    names = [p.name for p in FIXTURES.rglob("*") if p.is_file()]
    assert names
    assert [n for n in names if ps.is_sensitive_name(n)] == []


def test_gitlog_report_names_paths_only(git_env: None, tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    add_commit(repo, "martes/planted.env", "ENVMARK_9d2c=1\n", force=True)
    tree = ps.ProductTree(repo / "martes")
    text = ps.render(ps.run_scans(tree, ["CS-GITLOG"]), tree)
    assert "martes/planted.env" in text and "ENVMARK_9d2c" not in text


# --- S-50 additions: narrow allowances and pins on the shipped tree -----------------------------

MARTES_ROOT = HERE.parents[3]
DETECTORS_FILE = MARTES_ROOT / "src" / "martes" / "policy_data" / "private_data_detectors.json"


def test_the_shipped_detector_file_holds_credential_words_and_trips_no_text_rule() -> None:
    """S-34: the detector patterns hold credential words by necessity. The file is scanned like any
    other (no exemption: a literal token planted in it still fires, see the CS-CRED violation case)
    and the shipped file passes the K-19 text rules as it is."""
    text = DETECTORS_FILE.read_text(encoding="utf-8")
    assert "bearer" in text.lower() and "sk-" in text
    for rule, pattern in ps.CREDENTIAL_TEXT_RULES:
        assert pattern.search(text) is None, rule
    assert ps.CANARY_RE.search(text) is None


@pytest.mark.parametrize(
    "source",
    [
        "def _no_progress(report):\n    return None\n",  # names a parameter it does not use
        "def no_progress(_report):\n    return None\n",  # public
        "def _no_progress():\n    return None\n",  # no parameter: nothing says it is a callback
        "def _skip(_report):\n    return None\n",  # not a _no_ name
        "def _no_progress(_report):\n    pass\n",  # only ``return None`` is the exempt shape
    ],
)
def test_the_noop_callback_allowance_is_narrow(source: str, tmp_path: Path) -> None:
    root = tmp_path / "martes"
    target = root / "src" / "martes" / "evidence" / "hooks.py"
    target.parent.mkdir(parents=True)
    target.write_text(source, encoding="utf-8")
    assert run_one("CS-PLACEHOLDER", root) == {(("placeholder-body"), f"{P}/evidence/hooks.py"): 1}


def test_the_gate_pass_scan_treats_policy_as_the_only_issuer_package(tmp_path: Path) -> None:
    root = materialise("CS-GATEPASS", "clean", tmp_path)
    moved = root / "src" / "martes" / "orchestrate" / "gate.py"
    moved.write_text(
        (root / "src" / "martes" / "policy" / "gate.py").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    assert run_one("CS-GATEPASS", root) == {("issuer-construction", f"{P}/orchestrate/gate.py"): 1}


def test_the_gate_pass_scan_sees_the_widened_render_names(tmp_path: Path) -> None:
    """S85 / 8e §9: ``RenderPass``, ``RenderIssuer`` and ``_RENDER_MINTED`` are in the name sets.

    A synthetic tree exercises every widened limb from a module that is neither the issuer package
    nor ``llm/gate.py``: the constructor literals, the mint import and reference, and the lookup
    limb against both widened class names -- while the allowed owners (``policy/gate.py`` and
    ``llm/gate.py``) stay silent. A scan matching only ``GatePass``/``GatePassIssuer`` would find
    none of this.
    """
    root = tmp_path / "martes"
    evidence = root / "src" / "martes" / "evidence"
    evidence.mkdir(parents=True)
    (evidence / "render_mint.py").write_text(
        "from martes.llm.gate import RenderPass, RenderIssuer, _RENDER_MINTED\n"
        "\n"
        "\n"
        "def a():\n"
        '    return RenderIssuer(run_id="r")\n'
        "\n"
        "\n"
        "def b():\n"
        '    return RenderPass(run_id="r")\n'
        "\n"
        "\n"
        "def c(mod):\n"
        "    return mod._RENDER_MINTED\n"
        "\n"
        "\n"
        "def d(mod):\n"
        '    return getattr(mod, "RenderIssuer")\n'
        "\n"
        "\n"
        "def e(namespace):\n"
        '    return namespace["RenderPass"]\n'
        "\n"
        "\n"
        "def f(mod):\n"
        '    return getattr(mod, "Stranger")\n',
        encoding="utf-8",
    )
    # The allowed owners: ``RenderPass(`` in ``llm/gate.py`` and ``RenderIssuer(`` in ``policy/``.
    llm = root / "src" / "martes" / "llm"
    llm.mkdir(parents=True)
    (llm / "gate.py").write_text(
        "_MINT = object()\n"
        "_RENDER_MINTED = set()\n"
        "\n"
        "\n"
        "class RenderPass:\n"
        '    pass_kind = "RenderPass"\n'
        "\n"
        "\n"
        "class RenderIssuer:\n"
        "    def rendering(self):\n"
        "        return RenderPass()\n",
        encoding="utf-8",
    )
    policy = root / "src" / "martes" / "policy"
    policy.mkdir(parents=True)
    (policy / "gate.py").write_text(
        "from martes.llm.gate import RenderIssuer\n"
        "\n"
        "\n"
        "def build(run_id):\n"
        "    return RenderIssuer(run_id=run_id)\n",
        encoding="utf-8",
    )
    assert run_one("CS-GATEPASS", root) == {
        ("issuer-construction", f"{P}/evidence/render_mint.py"): 1,
        ("gate-pass-construction", f"{P}/evidence/render_mint.py"): 1,
        ("mint-import", f"{P}/evidence/render_mint.py"): 1,
        ("mint-reference", f"{P}/evidence/render_mint.py"): 1,
        # Both widened names fire; the stranger does not.
        ("gate-pass-lookup", f"{P}/evidence/render_mint.py"): 2,
    }


def test_the_gate_pass_scan_sees_the_widened_document_names(tmp_path: Path) -> None:
    """S88: ``DocumentPass``, ``DocumentIssuer`` and ``_DOCUMENT_MINTED`` are in the name sets.

    The same five limbs the render widening exercises, from a module that is neither the issuer
    package nor ``llm/gate.py``. Dropping the document names from the three sets would find none
    of this (F-D10).
    """
    root = tmp_path / "martes"
    evidence = root / "src" / "martes" / "evidence"
    evidence.mkdir(parents=True)
    (evidence / "document_mint.py").write_text(
        "from martes.llm.gate import DocumentPass, DocumentIssuer, _DOCUMENT_MINTED\n"
        "\n"
        "\n"
        "def a():\n"
        '    return DocumentIssuer(run_id="r")\n'
        "\n"
        "\n"
        "def b():\n"
        '    return DocumentPass(run_id="r")\n'
        "\n"
        "\n"
        "def c(mod):\n"
        "    return mod._DOCUMENT_MINTED\n"
        "\n"
        "\n"
        "def d(mod):\n"
        '    return getattr(mod, "DocumentIssuer")\n'
        "\n"
        "\n"
        "def e(namespace):\n"
        '    return namespace["DocumentPass"]\n',
        encoding="utf-8",
    )
    # The allowed owners: ``DocumentPass(`` in ``llm/gate.py`` and ``DocumentIssuer(`` in policy/.
    llm = root / "src" / "martes" / "llm"
    llm.mkdir(parents=True)
    (llm / "gate.py").write_text(
        "_MINT = object()\n"
        "_DOCUMENT_MINTED = set()\n"
        "\n"
        "\n"
        "class DocumentPass:\n"
        '    pass_kind = "DocumentPass"\n'
        "\n"
        "\n"
        "class DocumentIssuer:\n"
        "    def admitting(self, row):\n"
        "        return DocumentPass()\n",
        encoding="utf-8",
    )
    policy = root / "src" / "martes" / "policy"
    policy.mkdir(parents=True)
    (policy / "gate.py").write_text(
        "from martes.llm.gate import DocumentIssuer\n"
        "\n"
        "\n"
        "def build(run_id):\n"
        "    return DocumentIssuer(run_id=run_id)\n",
        encoding="utf-8",
    )
    assert run_one("CS-GATEPASS", root) == {
        ("issuer-construction", f"{P}/evidence/document_mint.py"): 1,
        ("gate-pass-construction", f"{P}/evidence/document_mint.py"): 1,
        ("mint-import", f"{P}/evidence/document_mint.py"): 1,
        ("mint-reference", f"{P}/evidence/document_mint.py"): 1,
        # Both document names fire the lookup limb; the allowed owners stay silent.
        ("gate-pass-lookup", f"{P}/evidence/document_mint.py"): 2,
    }


def test_the_rank_scan_only_looks_at_the_rank_package(tmp_path: Path) -> None:
    root = materialise("CS-RANKPURE", "violation", tmp_path)
    found = run_one("CS-RANKPURE", root)
    assert not any(path.endswith("evidence/clock.py") for _, path in found)


# --- S-50r / the change record: the route-literal count and the retired surfaces on the tree ---


def _product_py_files() -> list[tuple[str, ast.Module]]:
    out: list[tuple[str, ast.Module]] = []
    src = MARTES_ROOT / "src" / "martes"
    for path in sorted(src.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        out.append((path.relative_to(MARTES_ROOT).as_posix(), tree))
    return out


def test_the_route_literal_lives_in_one_module_and_one_data_file() -> None:
    """The round-2 O-3 restatement, as a count: the ``/v1/systemone`` literal appears in exactly
    one product module (the constant, ``llm/roles.py``) -- every other py mention is a docstring
    -- and is bound once in the one data file (``egress/policy/daemon_binding.json``). The call
    site (``llm/client.py``) uses the imported symbol. The retired route is gone: ``/api/chat``
    and ``LOCAL_CHAT_PATH`` appear nowhere in the product tree (S-85, S-40r)."""
    src = MARTES_ROOT / "src" / "martes"
    literal_files = [
        name
        for name, tree in _product_py_files()
        for _, value in ps.string_constants(tree)
        if value == "/v1/systemone"  # string_constants already excludes docstrings
    ]
    assert literal_files == ["src/martes/llm/roles.py"]
    binding = (src / "egress" / "policy" / "daemon_binding.json").read_text(encoding="utf-8")
    assert binding.count("/v1/systemone") == 1
    for path in src.rglob("*.py"):
        if "__pycache__" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        assert "/api/chat" not in text, path.relative_to(MARTES_ROOT)
        assert "LOCAL_CHAT_PATH" not in text, path.relative_to(MARTES_ROOT)


def test_the_systemone_symbol_is_defined_once_and_used_at_the_call_site() -> None:
    uses: dict[str, int] = {}
    for name, tree in _product_py_files():
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == "SYSTEMONE_PATH":
                uses[name] = uses.get(name, 0) + 1
    assert uses == {"src/martes/llm/roles.py": 2, "src/martes/llm/client.py": 1}


def test_the_classifier_never_mentions_the_retired_request_keys() -> None:
    """The design record (2) on the shipped tree: no ``images`` identifier or literal anywhere,
    and no retired request-key constant in ``llm/`` or ``egress/`` (the CS-REQUESTSURFACES scan
    above is the fixture-tested instrument; this is its shipped-tree verdict)."""
    found = ps.run_scans(ps.ProductTree(MARTES_ROOT), ["CS-REQUESTSURFACES"])[0].findings
    assert list(found) == []
