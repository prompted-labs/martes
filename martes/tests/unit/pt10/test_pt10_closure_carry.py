"""Offline tests: the import-closure script and the carry-check tool (S-52a, amendment 3 s3.2).

A tiny synthetic repository is built in a temporary directory and committed with ``git``; the
real repository is only read, never written.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from proving.pt10.carry import PinRecord, carry_check, load_pin
from proving.pt10.carry import main as carry_main
from proving.pt10.closure import (
    FsTree,
    GitTree,
    closure_document,
    compute_closure,
    paths_of,
)
from proving.pt10.closure import main as closure_main
from proving.runner import RunnerRefused

ENGINE = "sha256:" + "1" * 64
RUNNER = "sha256:" + "2" * 64
ENGINE2 = "sha256:" + "3" * 64
BUNDLE = {"classifier_prompt": "a" * 64, "options": "b" * 64}

FILES = {
    "martes/src/martes/__init__.py": "",
    "martes/src/martes/llm/__init__.py": "",
    "martes/src/martes/llm/client.py": "from martes.llm import helper\nimport json\n",
    "martes/src/martes/llm/helper.py": "X = 1\n",
    "martes/src/martes/policy/__init__.py": "",
    "martes/src/martes/policy/gate.py": "from martes.llm.client import X\n",
    "martes/src/martes/docs_only.py": "Y = 1\n",
    "martes/tests/proving/pt10/run.py": (
        "from __future__ import annotations\n"
        "from typing import TYPE_CHECKING\n"
        "from proving.pt10 import gates\n"
        "from . import records\n"
        "if TYPE_CHECKING:\n"
        "    from proving.runner.errors import E\n"
        "def lazy() -> None:\n"
        "    import proving.runner.lazy\n"
    ),
    "martes/tests/proving/pt10/rerun.py": "from proving.pt10.run import lazy\n",
    "martes/tests/proving/pt10/gates.py": "import hashlib\n",
    "martes/tests/proving/pt10/records.py": "Z = 1\n",
    "martes/tests/proving/runner/errors.py": "E = 1\n",
    "martes/tests/proving/runner/lazy.py": "L = 1\n",
    "martes/tests/proving/unrelated.py": "U = 1\n",
    "docs/readme.md": "docs\n",
}


def _git(root: Path, *args: str) -> str:
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "HOME": str(root),
        "PATH": "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
    }
    done = subprocess.run(  # noqa: S603
        ["git", "-c", "commit.gpgsign=false", "-C", str(root), *args],  # noqa: S607
        capture_output=True,
        check=True,
        text=True,
        env=env,
    )
    return done.stdout.strip()


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _commit(root: Path, message: str) -> str:
    _git(root, "add", "-A")
    _git(root, "commit", "-q", "-m", message)
    return _git(root, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _write(root, FILES)
    return root


def _pin(pin_id: str, sha: str, **fields: Any) -> PinRecord:
    base: dict[str, Any] = {
        "engine_digest": ENGINE,
        "test_runner_digest": RUNNER,
        "export_verified": True,
        "bundle": dict(BUNDLE),
    }
    base.update(fields)
    return PinRecord(pin_id=pin_id, sha=sha, **base)


# ---------------------------------------------------------------------------- the closure


def test_the_closure_follows_every_kind_of_import(repo: Path) -> None:
    modules = compute_closure(FsTree(repo), ["proving.pt10.run"])
    assert set(modules) == {
        "proving.pt10.run",
        "proving.pt10.gates",  # a from-import of a submodule
        "proving.pt10.records",  # a relative import
        "proving.runner.errors",  # under TYPE_CHECKING: included on purpose
        "proving.runner.lazy",  # inside a function: a lazy import still counts
    }
    assert "martes/tests/proving/unrelated.py" not in modules.values()


def test_a_dotted_import_pulls_in_the_parents_and_from_imports_the_name(repo: Path) -> None:
    modules = compute_closure(FsTree(repo), ["martes.policy.gate"])
    assert set(modules) >= {
        "martes",
        "martes.policy",
        "martes.policy.gate",
        "martes.llm",
        "martes.llm.client",
        "martes.llm.helper",
    }


def test_the_document_is_a_sorted_list_with_a_hash_over_the_paths(repo: Path) -> None:
    document = closure_document(FsTree(repo))
    names = [m["module"] for m in document["modules"]]
    assert names == sorted(names)  # the list is sorted by module name
    paths = [m["path"] for m in document["modules"]]
    listed = sorted(paths)  # the hash is over the sorted paths
    assert document["list_sha256"] == hashlib.sha256("\n".join(listed).encode("utf-8")).hexdigest()
    assert document["count"] == len(paths) and "martes/src/martes/llm/client.py" in paths
    assert "martes/src/martes/docs_only.py" not in paths
    assert document == closure_document(FsTree(repo))  # deterministic


def test_the_closure_detects_a_planted_new_import(repo: Path) -> None:
    before = closure_document(FsTree(repo))
    _write(
        repo,
        {
            "martes/tests/proving/pt10/gates.py": "import hashlib\nimport proving.runner.planted\n",
            "martes/tests/proving/runner/planted.py": "P = 1\n",
        },
    )
    after = closure_document(FsTree(repo))
    assert before["list_sha256"] != after["list_sha256"]
    assert paths_of(after) - paths_of(before) == {"martes/tests/proving/runner/planted.py"}


def test_a_removed_import_changes_the_closure_too(repo: Path) -> None:
    before = closure_document(FsTree(repo))
    _write(repo, {"martes/tests/proving/pt10/run.py": "from proving.pt10 import gates\n"})
    after = closure_document(FsTree(repo))
    assert paths_of(before) - paths_of(after)


def test_the_closure_at_a_sha_equals_the_working_tree_closure(repo: Path) -> None:
    sha = _commit(repo, "base")
    assert (
        closure_document(GitTree(repo, sha), sha=sha)["list_sha256"]
        == (closure_document(FsTree(repo))["list_sha256"])
    )
    with pytest.raises(RunnerRefused):
        GitTree(repo, "not-a-sha")
    with pytest.raises(RunnerRefused):
        GitTree(repo, "0" * 40)


def test_a_case_colliding_from_import_is_not_admitted_as_a_module(repo: Path) -> None:
    """``from martes.pkg import Mod`` beside ``pkg/mod.py`` names no module (S-61c F-01).

    A ``Path.is_file()`` probe is case-insensitive on some filesystems, so the candidate
    ``martes.pkg.Mod`` resolves to ``pkg/mod.py`` and the closure records a path the git
    tree does not hold. Exact directory-entry resolution must refuse it, and an export
    reading and a ``GitTree`` reading of the same tree must agree.
    """
    _write(
        repo,
        {
            "martes/src/martes/pkg/__init__.py": "",
            "martes/src/martes/pkg/mod.py": "M = 1\n",
            "martes/src/martes/llm/helper.py": "from martes.pkg.mod import M\nX = 1\n",
            "martes/src/martes/policy/gate.py": (
                "from martes.llm.client import X\nfrom martes.pkg import Mod\n"
            ),
        },
    )
    modules = compute_closure(FsTree(repo), ["martes.policy.gate"])
    assert modules["martes.pkg.mod"] == "martes/src/martes/pkg/mod.py"
    assert "martes.pkg.Mod" not in modules
    assert "martes/src/martes/pkg/Mod.py" not in set(modules.values())
    sha = _commit(repo, "case-collision")
    tree_document = closure_document(GitTree(repo, sha), sha=sha)
    document = closure_document(FsTree(repo))
    assert paths_of(document) == paths_of(tree_document)
    assert document["list_sha256"] == tree_document["list_sha256"]


def test_a_source_that_does_not_parse_is_refused(repo: Path) -> None:
    _write(repo, {"martes/tests/proving/pt10/records.py": "def broken(:\n"})
    with pytest.raises(RunnerRefused) as caught:
        closure_document(FsTree(repo))
    assert caught.value.reason_code == "closure_source_unparseable"


def test_the_closure_cli_writes_the_document(repo: Path, tmp_path: Path) -> None:
    out = tmp_path / "closure.json"
    assert closure_main(["--repo", str(repo), "--out", str(out)]) == 0
    assert json.loads(out.read_text(encoding="utf-8"))["schema"] == "martes.pt10.closure/1"


# ----------------------------------------------------------------- the repo root (S-62a F-02)


def _export_of(repo: Path, dest: Path) -> Path:
    """A ``<sha>:martes``-shaped export directory: every ``martes/...`` file one level down."""
    source = repo / "martes"
    dest.mkdir(parents=True, exist_ok=True)
    for path in sorted(p for p in source.rglob("*") if p.is_file()):
        target = dest / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    return dest


def test_a_wrong_root_fails_closed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    empty = tmp_path / "nowhere"
    empty.mkdir()
    out = tmp_path / "closure.json"
    assert closure_main(["--repo", str(empty), "--out", str(out)]) == 2
    assert not out.exists() and "closure_root_unresolved" in capsys.readouterr().err
    # A root that resolves but holds no entry point is refused too, not an empty closure.
    shallow = tmp_path / "shallow"
    (shallow / "martes" / "src" / "martes").mkdir(parents=True)
    (shallow / "martes" / "src" / "martes" / "__init__.py").write_text("", encoding="utf-8")
    assert closure_main(["--repo", str(shallow)]) == 2
    assert "closure_entry_unresolved" in capsys.readouterr().err
    # A root that resolves to nothing at all is refused with an empty-closure reason.
    emptier = tmp_path / "emptier"
    (emptier / "martes" / "src").mkdir(parents=True)
    assert closure_main(["--repo", str(emptier)]) == 2
    assert "closure_empty" in capsys.readouterr().err


def test_the_carry_check_fails_closed_on_a_wrong_root(
    repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    p0, pn = _two_commits(repo)
    first, second = (
        _pin_file(tmp_path / "p0.json", sha=p0),
        _pin_file(tmp_path / "pn.json", sha=pn, pin_id="P1"),
    )
    out = tmp_path / "carry.json"
    root = tmp_path / "not-a-repo"
    root.mkdir()
    code = carry_main(
        ["--repo", str(root), "--p0", str(first), "--pn", str(second), "--out", str(out)]
    )
    assert code == 1
    document = json.loads(out.read_text(encoding="utf-8"))
    assert document["carry_possible"] is False
    inv5 = _inv(document, 5)
    assert inv5["holds"] is None and inv5["reason"] == "closure_root_not_a_repository"
    capsys.readouterr()


def test_the_closure_runs_over_a_git_archive_export(repo: Path, tmp_path: Path) -> None:
    """An export of ``<sha>:martes`` shifts every ``martes/...`` path one level down."""
    export = _export_of(repo, tmp_path / "export")
    document = closure_document(FsTree(export))
    assert document["list_sha256"] == closure_document(FsTree(repo))["list_sha256"]
    assert document["count"] > 0
    # With a sha there is no repository behind an export: it refuses rather than fakes a compare.
    sha = _commit(repo, "for-export")
    with pytest.raises(RunnerRefused):
        closure_document(GitTree(export, sha))
    assert closure_main(["--repo", str(export), "--sha", sha]) == 2


def test_a_planted_new_import_is_detected_in_the_working_tree_and_in_an_export(
    repo: Path, tmp_path: Path
) -> None:
    export = _export_of(repo, tmp_path / "export")
    before_repo, before_export = closure_document(FsTree(repo)), closure_document(FsTree(export))
    assert before_repo["list_sha256"] == before_export["list_sha256"]
    planted = {
        "martes/tests/proving/pt10/gates.py": "import hashlib\nimport proving.runner.planted\n",
        "martes/tests/proving/runner/planted.py": "P = 1\n",
    }
    _write(repo, planted)
    for rel, text in planted.items():
        (export / rel.removeprefix("martes/")).write_text(text, encoding="utf-8")
    after_repo, after_export = closure_document(FsTree(repo)), closure_document(FsTree(export))
    assert after_repo["list_sha256"] != before_repo["list_sha256"]
    assert after_export["list_sha256"] == after_repo["list_sha256"]
    assert paths_of(after_export) - paths_of(before_export) == {
        "martes/tests/proving/runner/planted.py"
    }


def test_running_from_the_martes_subdirectory_yields_the_same_closure(repo: Path) -> None:
    assert closure_document(FsTree(repo / "martes")) == closure_document(FsTree(repo))


def test_the_real_repository_closure_holds_the_harness_and_the_classifier_path() -> None:
    root = Path(__file__).resolve().parents[4]
    document = closure_document(FsTree(root))
    paths = paths_of(document)
    assert {
        "martes/tests/proving/pt10/run.py",
        "martes/tests/proving/pt10/rerun.py",
        "martes/src/martes/llm/client.py",
        "martes/src/martes/policy/decision.py",
    } <= paths
    # A harness test file is not a dependency of the harness.
    assert not any(p.startswith("martes/tests/unit/") for p in paths)
    # Support that only tests use is outside the closure.
    assert "martes/tests/proving/pt10/synthetic.py" not in paths


# ---------------------------------------------------------------------------- the carry check


def _two_commits(repo: Path, change: dict[str, str] | None = None) -> tuple[str, str]:
    p0 = _commit(repo, "p0")
    _write(repo, change if change is not None else {"docs/readme.md": "changed docs\n"})
    return p0, _commit(repo, "pn")


def _inv(result: dict[str, Any], number: int) -> dict[str, Any]:
    return next(i for i in result["invariants"] if i["n"] == number)


def test_nothing_changed_means_carry_is_possible(repo: Path) -> None:
    p0, pn = _two_commits(repo)
    result = carry_check(repo, _pin("P0", p0), _pin("P1", pn))
    assert result["carry_possible"] is True and result["unevaluated"] == []
    assert _inv(result, 5)["diff_empty"] is True


def test_a_planted_change_in_the_classifier_paths_is_detected(repo: Path) -> None:
    p0, pn = _two_commits(repo, {"martes/src/martes/llm/helper.py": "X = 2\n"})
    result = carry_check(repo, _pin("P0", p0), _pin("P1", pn, engine_digest=ENGINE2))
    inv5 = _inv(result, 5)
    assert inv5["holds"] is False
    assert inv5["changed"]["a_classifier_paths"] == ["martes/src/martes/llm/helper.py"]
    assert result["carry_possible"] is False


def test_a_planted_change_in_the_import_closure_only_is_detected(repo: Path) -> None:
    # errors.py is outside the classifier prefixes; only the closure watches it.
    p0, pn = _two_commits(repo, {"martes/tests/proving/runner/errors.py": "E = 2\n"})
    result = carry_check(repo, _pin("P0", p0), _pin("P1", pn, engine_digest=ENGINE2))
    inv5 = _inv(result, 5)
    assert inv5["changed"]["a_classifier_paths"] == []
    assert inv5["changed"]["c_closure"] == ["martes/tests/proving/runner/errors.py"]
    assert inv5["holds"] is False and result["carry_possible"] is False


def test_a_new_module_in_the_closure_fails_carry_whatever_the_diff_says(repo: Path) -> None:
    p0 = _commit(repo, "p0")
    _write(
        repo,
        {
            "martes/tests/proving/pt10/records.py": "import proving.runner.newcomer\n",
            "martes/tests/proving/runner/newcomer.py": "N = 1\n",
        },
    )
    pn = _commit(repo, "pn")
    result = carry_check(repo, _pin("P0", p0), _pin("P1", pn, engine_digest=ENGINE2))
    closure = _inv(result, 5)["closure"]
    assert closure["equal_as_sets"] is False
    assert closure["only_in_pn"] == ["martes/tests/proving/runner/newcomer.py"]
    assert _inv(result, 5)["holds"] is False


def test_a_change_in_the_build_inputs_is_detected(repo: Path) -> None:
    p0, pn = _two_commits(repo, {"martes/uv.lock": "locked\n"})
    result = carry_check(
        repo, _pin("P0", p0), _pin("P1", pn, test_runner_digest="sha256:" + "4" * 64)
    )
    assert _inv(result, 5)["changed"]["b_build_inputs"] == ["martes/uv.lock"]
    assert result["carry_possible"] is False


def test_a_change_outside_the_watched_set_does_not_stop_carry(repo: Path) -> None:
    p0, pn = _two_commits(repo, {"martes/src/martes/docs_only.py": "Y = 2\n"})
    result = carry_check(repo, _pin("P0", p0), _pin("P1", pn, engine_digest=ENGINE2))
    assert _inv(result, 5)["holds"] is True and result["carry_possible"] is True


def test_equal_images_built_from_verified_exports_make_invariant_five_trivial(repo: Path) -> None:
    p0, pn = _two_commits(repo, {"martes/src/martes/llm/helper.py": "X = 2\n"})
    result = carry_check(repo, _pin("P0", p0), _pin("P1", pn))
    inv4, inv5 = _inv(result, 4), _inv(result, 5)
    assert (
        inv4["engine_and_test_runner_digests_equal"] is True
        and inv5["holds_trivially_by_equal_images"]
    )
    assert result["carry_possible"] is True


def test_a_changed_bundle_entry_fails_invariant_one_by_name_never_by_value(repo: Path) -> None:
    p0, pn = _two_commits(repo)
    changed = {**BUNDLE, "options": "c" * 64}
    result = carry_check(repo, _pin("P0", p0), _pin("P1", pn, bundle=changed))
    inv1 = _inv(result, 1)
    assert inv1["holds"] is False and inv1["differing_entries"] == ["options"]
    assert "c" * 64 not in json.dumps(result) and result["carry_possible"] is False


def test_an_unverified_export_fails_invariant_four(repo: Path) -> None:
    p0, pn = _two_commits(repo)
    result = carry_check(repo, _pin("P0", p0), _pin("P1", pn, export_verified=False))
    assert _inv(result, 4)["holds"] is False and result["carry_possible"] is False


def test_what_cannot_be_evaluated_is_not_carried(repo: Path) -> None:
    p0, pn = _two_commits(repo)
    missing = carry_check(repo, _pin("P0", p0, bundle=None), _pin("P1", pn))
    assert _inv(missing, 1)["holds"] is None and 1 in missing["unevaluated"]
    unknown = carry_check(repo, _pin("P0", p0, export_verified=None), _pin("P1", pn))
    assert _inv(unknown, 4)["holds"] is None and not unknown["carry_possible"]
    bad_sha = carry_check(repo, _pin("P0", p0), _pin("P1", "0" * 40))
    assert _inv(bad_sha, 5)["holds"] is None and bad_sha["carry_possible"] is False


# ---------------------------------------------------------------------------- pin records


def _pin_file(path: Path, **changes: Any) -> Path:
    document: dict[str, Any] = {
        "schema": "martes.pt10.pin/1",
        "pin_id": "P0",
        "sha": "a" * 40,
        "engine_digest": ENGINE,
        "test_runner_digest": RUNNER,
        "export_verified": True,
        "bundle": BUNDLE,
        "loaded_config_files": ["martes/deploy/site.yaml"],
        "catalog_pt10_paths": [],
    }
    document.update(changes)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def test_a_pin_record_loads(tmp_path: Path) -> None:
    pin = load_pin(_pin_file(tmp_path / "p0.json"))
    assert pin.pin_id == "P0" and pin.bundle == BUNDLE and pin.export_verified is True


@pytest.mark.parametrize(
    "change",
    [
        {"schema": "other"},
        {"unknown_field": 1},
        {"engine_digest": "sha256:short"},
        {"bundle": {"Bad Name": "a" * 64}},
        {"bundle": {"ok": "not-hex"}},
        {"export_verified": "yes"},
        {"loaded_config_files": ["../escape"]},
        {"catalog_pt10_paths": ["/absolute"]},
        {"pin_id": 7},
    ],
)
def test_a_malformed_pin_record_is_refused(tmp_path: Path, change: dict[str, Any]) -> None:
    with pytest.raises(RunnerRefused):
        load_pin(_pin_file(tmp_path / "p.json", **change))


def test_the_carry_cli_exits_nonzero_when_carry_is_not_possible(repo: Path, tmp_path: Path) -> None:
    p0, pn = _two_commits(repo, {"martes/src/martes/llm/helper.py": "X = 2\n"})
    first = _pin_file(tmp_path / "p0.json", sha=p0)
    second = _pin_file(tmp_path / "p1.json", sha=pn, pin_id="P1", engine_digest=ENGINE2)
    out = tmp_path / "carry.json"
    code = carry_main(
        ["--repo", str(repo), "--p0", str(first), "--pn", str(second), "--out", str(out)]
    )
    assert code == 1
    assert json.loads(out.read_text(encoding="utf-8"))["carry_possible"] is False
    same = _pin_file(tmp_path / "p2.json", sha=pn, pin_id="P2")
    assert (
        carry_main(["--repo", str(repo), "--p0", str(same), "--pn", str(same), "--out", str(out)])
        == 0
    )
