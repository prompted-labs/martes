"""S-53a: the run inputs file, the freeze-bundle check and the host assembly's pure parts. Offline.

No daemon, no member text: the inputs are synthetic JSON in a temporary evidence directory.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from proving.cases.pt10.assemble import (
    _NOT_APPLICABLE_NOTE,
    HOST_ONLY_NOT_APPLICABLE,
    NotApplicableSinkSet,
    duration_seconds,
    host_layer_overrides,
    load_manifest_for,
)
from proving.cases.pt10.inputs import (
    INPUTS_SCHEMA,
    RunInputs,
    check_freeze_bundle,
    load_inputs,
    package_asset_root,
)
from proving.cases.pt10.pins import (
    CHALLENGER_TAG,
    CLASSIFIER_EVALS,
    FIXTURES_FILE,
    MANIFEST_DEV,
    MANIFEST_GATE,
    MODEL_PINS,
    PRIMARY_TAG,
)
from proving.pt10.manifest import load_manifest
from proving.pt10.records import event_line
from proving.runner.errors import RunnerRefused
from proving.sinks.enumerator import BytesSink
from proving.sinks.m1 import scan_token

NAME = "pt10_inputs.json"
SHA = "c" * 64

# The bundle fixture's model set: the single wrapper-bearing tag the seam ships (wrapper.
# autotrust_jev_35b.json, S-34r). pins.py's primary/challenger set is the pre-pin record; the
# re-pointed pin (a recorded decision) and the re-recorded bundle land with S-64c-r/S-59r, so the
# fixture pins the wrapper check to the tag that exists instead of failing on one that cannot.
BUNDLE_TAG = "autotrust-jev:35b"
BUNDLE_DIGESTS = {BUNDLE_TAG: "1" * 64}


def _document(**changes: Any) -> dict[str, Any]:
    # S-52a-r: a configuration body is the label alone (the seam has no variant parameters).
    base: dict[str, Any] = {
        "schema": INPUTS_SCHEMA,
        "freeze_bundle": {"path": "/x/bundle.json", "sha256": SHA},
        "embedding_tag": "embedder:1",
        "models": {
            PRIMARY_TAG: {"T-min": {}, "T-on": {}},
            CHALLENGER_TAG: {"T-min": {}, "T-on": {}},
        },
    }
    return {**base, **changes}


def _write(tmp_path: Path, document: dict[str, Any]) -> Path:
    (tmp_path / NAME).write_text(json.dumps(document), encoding="utf-8")
    return tmp_path


def _refused(tmp_path: Path) -> str:
    with pytest.raises(RunnerRefused) as caught:
        load_inputs(tmp_path, NAME)
    return caught.value.reason_code


def test_a_well_formed_inputs_file_loads(tmp_path: Path) -> None:
    inputs = load_inputs(_write(tmp_path, _document()), NAME)
    assert inputs.embedding_tag == "embedder:1"
    assert inputs.governing == PRIMARY_TAG
    # S-52a-r: the labels only -- no diag-noformat, no think, no num_predict.
    primary = inputs.model(PRIMARY_TAG)
    assert set(primary.configs) == {"T-min", "T-on"}
    challenger = inputs.model(CHALLENGER_TAG)
    assert set(challenger.configs) == {"T-min", "T-on"}


def test_the_bundle_is_optional_for_a_development_round(tmp_path: Path) -> None:
    document = _document()
    del document["freeze_bundle"]
    inputs = load_inputs(_write(tmp_path, document), NAME)
    assert inputs.bundle_path is None
    with pytest.raises(RunnerRefused) as caught:
        check_freeze_bundle(inputs, manifest_sha256=SHA, digests={})
    assert caught.value.reason_code == "freeze_bundle_not_recorded"


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"schema": "other/1"}, "pt10_inputs_schema"),
        ({"models": {}}, "pt10_inputs_invalid"),
        ({"models": {PRIMARY_TAG: {"T-on": {}}}}, "pt10_inputs_invalid"),  # no T-min
        ({"models": {PRIMARY_TAG: {"T-min": {}, "T-x": {}}}}, "pt10_inputs_invalid"),
        ({"models": {PRIMARY_TAG: {"T-min": {"temperature": 0}}}}, "pt10_inputs_invalid"),
        ({"models": {PRIMARY_TAG: {"T-min": {"num_predict": 0}}}}, "pt10_inputs_invalid"),
        ({"freeze_bundle": {"path": "/x", "sha256": "short"}}, "pt10_inputs_invalid"),
        ({"governing": "unlisted:1b"}, "pt10_inputs_invalid"),
        ({"carry": {"fails": "yes"}}, "pt10_inputs_invalid"),
        ({"p0": {PRIMARY_TAG: {"status": "unknown"}}}, "pt10_inputs_invalid"),
        ({"p0": {PRIMARY_TAG: {"status": "void"}}}, "pt10_inputs_void_without_evidence"),
    ],
)
def test_a_malformed_inputs_file_is_refused(
    tmp_path: Path, changes: dict[str, Any], reason: str
) -> None:
    assert _refused(_write(tmp_path, _document(**changes))) == reason


def test_a_missing_oversized_or_non_json_file_is_refused(tmp_path: Path) -> None:
    assert _refused(tmp_path) == "pt10_inputs_missing"
    (tmp_path / NAME).write_bytes(b"{" * 10)
    assert _refused(tmp_path) == "pt10_inputs_not_json"
    (tmp_path / NAME).write_bytes(b" " * (1024 * 1024 + 1))
    assert _refused(tmp_path) == "pt10_inputs_too_large"


def test_p0_and_carry_are_read(tmp_path: Path) -> None:
    document = _document(
        p0={
            PRIMARY_TAG: {"status": "passed", "identity_events": "/x/events.jsonl"},
            CHALLENGER_TAG: {
                "status": "void",
                "void_evidence": "voided: defect fixed in martes/src/martes/llm/client.py",
            },
        },
        carry={"fails": True},
    )
    inputs = load_inputs(_write(tmp_path, document), NAME)
    assert inputs.carry is not None and inputs.carry.fails is True
    assert inputs.p0[PRIMARY_TAG].identity_events == Path("/x/events.jsonl")
    assert inputs.p0[CHALLENGER_TAG].void_evidence is not None
    assert "martes/src/martes/" in inputs.p0[CHALLENGER_TAG].void_evidence


# ---------------------------------------------------------------------------- the void evidence


@pytest.mark.parametrize(
    "evidence",
    [
        "voided per the driver",
        "ledger row 12",
        "defect fixed in martes/tests/nonwatched/thing.py",
        "defect in deploy/scripts/helpers.sh",
    ],
)
def test_a_void_evidence_naming_no_watched_set_file_is_refused(
    tmp_path: Path, evidence: str
) -> None:
    """F-53v-06: the void is the one route by which a P0 fail is set aside; its evidence must
    name a file of the watched set (a non-empty string alone was accepted pre-fix)."""
    document = _document(p0={PRIMARY_TAG: {"status": "void", "void_evidence": evidence}})
    assert _refused(_write(tmp_path, document)) == "pt10_inputs_void_evidence_not_watched"


@pytest.mark.parametrize(
    "evidence",
    [
        "defect in martes/src/martes/llm/client.py, fixed at pin P2",
        "defect in martes/tests/proving/pt10/records.py (the leak checker)",
        "defect in martes/evals/c26_v1/classifier/parser_fixtures.json",
        "defect in martes/pyproject.toml (a constraint moved a cap)",
        "defect in martes/deploy/test-runner/Dockerfile",
        "voided: martes/deploy/compose.yaml passed the wrong env",
    ],
)
def test_a_void_evidence_naming_a_watched_set_file_is_read(tmp_path: Path, evidence: str) -> None:
    document = _document(p0={PRIMARY_TAG: {"status": "void", "void_evidence": evidence}})
    inputs = load_inputs(_write(tmp_path, document), NAME)
    assert inputs.p0[PRIMARY_TAG].status == "void"


def test_a_void_without_any_evidence_is_still_refused(tmp_path: Path) -> None:
    document = _document(p0={PRIMARY_TAG: {"status": "void", "void_evidence": "  "}})
    assert _refused(_write(tmp_path, document)) == "pt10_inputs_void_without_evidence"


# ---------------------------------------------------------------------------- the head-to-head


def test_the_head_to_head_names_the_primary_s_records(tmp_path: Path) -> None:
    document = _document(head_to_head={"primary_records": "/x/S-65a/pt10/run1"})
    inputs = load_inputs(_write(tmp_path, document), NAME)
    assert inputs.head_to_head_primary == Path("/x/S-65a/pt10/run1")


def test_a_malformed_head_to_head_is_refused(tmp_path: Path) -> None:
    changes: list[dict[str, Any]] = [
        {"head_to_head": {}},
        {"head_to_head": {"primary_records": "", "extra": 1}},
    ]
    for change in changes:
        assert _refused(_write(tmp_path, _document(**change))) == "pt10_inputs_invalid"
    document = _document()
    document["head_to_head"] = "no"
    assert _refused(_write(tmp_path, document)) == "pt10_inputs_invalid"


# ---------------------------------------------------------------------------- the freeze bundle


def _shipped_bundle(manifest_sha: str, digests: dict[str, str]) -> dict[str, Any]:
    """A bundle in the S-59 seam shape, built from the live shipped assets that still shape it.

    S-52a-r/S-59r: the retired assets (options_json, the thinking claims, the
    ``policy_decision_format`` schema) are no longer bundle-checked, so the fixture does not
    carry them; the retained shape is the manifest, the single governing leg's full digest, and
    the prompt text and wrapper -- with no ``seeds`` node, that limb being retired with subject
    (the post-freeze change record)."""
    from martes.llm.classifier import load_wrapper

    root = package_asset_root()

    def _sha(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    wrappers: dict[str, Any] = {}
    for tag in digests:
        name = load_wrapper(tag).file_name
        key = "wrapper_" + name.removeprefix("wrapper.").removesuffix(".json")
        wrappers[key] = {
            "path": f"martes/src/martes/prompts/classifier/{name}",
            "sha256": _sha(root / name),
        }
    tag, digest = next(iter(digests.items()))
    return {
        "eval_set": {"manifests": {"manifest_gate.jsonl": {"sha256": manifest_sha}}},
        "designation": {"single_governing_leg": {"model_tag": tag, "full_digest": digest}},
        "prompt_assets": {
            "policy_md": {"sha256": _sha(root / "policy.md")},
            **wrappers,
        },
    }


def _bundle_inputs(
    tmp_path: Path,
    digests: dict[str, str],
    *,
    manifest_sha: str | None = None,
    mutate: Any = None,
) -> tuple[RunInputs, str]:
    """A run inputs file naming a written bundle; ``mutate`` corrupts the bundle document."""
    manifest = load_manifest(MANIFEST_GATE)
    document = _shipped_bundle(manifest.sha256, digests)
    if mutate is not None:
        mutate(document)
    if manifest_sha is not None:
        document["eval_set"]["manifests"]["manifest_gate.jsonl"]["sha256"] = manifest_sha
    path = tmp_path / "bundle.json"
    data = json.dumps(document).encode("utf-8")
    path.write_bytes(data)
    document_inputs = _document(
        freeze_bundle={"path": str(path), "sha256": hashlib.sha256(data).hexdigest()}
    )
    inputs = load_inputs(_write(tmp_path, document_inputs), NAME)
    return inputs, manifest.sha256


def _refused_check(tmp_path: Path, reason: str, *, mutate: Any = None) -> None:
    inputs, manifest_sha = _bundle_inputs(tmp_path, dict(BUNDLE_DIGESTS), mutate=mutate)
    with pytest.raises(RunnerRefused) as caught:
        check_freeze_bundle(inputs, manifest_sha256=manifest_sha, digests=dict(BUNDLE_DIGESTS))
    assert caught.value.reason_code == reason


def test_a_recorded_bundle_matching_the_run_passes(tmp_path: Path) -> None:
    inputs, manifest_sha = _bundle_inputs(tmp_path, dict(BUNDLE_DIGESTS))
    check_freeze_bundle(inputs, manifest_sha256=manifest_sha, digests=dict(BUNDLE_DIGESTS))


def test_a_bundle_that_does_not_name_the_manifest_or_a_digest_is_refused(tmp_path: Path) -> None:
    _refused_check(
        tmp_path,
        "freeze_bundle_lacks_manifest",
        mutate=lambda d: d["eval_set"]["manifests"]["manifest_gate.jsonl"].update(
            {"sha256": "d" * 64}
        ),
    )
    _refused_check(
        tmp_path,
        "freeze_bundle_lacks_digest",
        mutate=lambda d: d["designation"].pop("single_governing_leg"),
    )


def test_a_bundle_whose_digest_contradicts_its_own_designation_is_refused(tmp_path: Path) -> None:
    """The digest must come from the bundle's own governing-leg entry, not from anywhere in the
    document: a re-pointed tag's digest riding a stray field no longer passes."""

    def mutate(document: dict[str, Any]) -> None:
        document["note"] = {"loose_digest": "2" * 64}
        document["designation"]["single_governing_leg"]["full_digest"] = "e" * 64

    _refused_check(tmp_path, "freeze_bundle_lacks_digest", mutate=mutate)


def test_a_legacy_two_model_designation_cannot_satisfy_the_check(tmp_path: Path) -> None:
    """The post-freeze change record: the retired ``primary``/``challenger`` designation is read
    by nothing, so a bundle carrying the governing digest only there still refuses -- the
    strengthening the single-leg read takes by construction."""

    def mutate(document: dict[str, Any]) -> None:
        leg = document["designation"].pop("single_governing_leg")
        document["designation"]["primary"] = {
            "model_tag": leg["model_tag"],
            "sha256_digest": leg["full_digest"],
        }

    _refused_check(tmp_path, "freeze_bundle_lacks_digest", mutate=mutate)


def test_a_bundle_whose_prompt_sha_differs_from_the_shipped_text_is_refused(tmp_path: Path) -> None:
    """F-53v-02: the run's first scored call is made with the shipped prompt text; a bundle
    naming another prompt sha is a different freeze and refuses before any call."""
    _refused_check(
        tmp_path,
        "freeze_bundle_sha_mismatch",
        mutate=lambda d: d["prompt_assets"]["policy_md"].update({"sha256": "0" * 64}),
    )


def test_a_bundle_whose_wrapper_sha_differs_is_refused(tmp_path: Path) -> None:
    _refused_check(
        tmp_path,
        "freeze_bundle_sha_mismatch",
        mutate=lambda d: d["prompt_assets"]["wrapper_autotrust_jev_35b"].update(
            {"sha256": "0" * 64}
        ),
    )


def test_the_retired_bundle_sections_are_not_checked(tmp_path: Path) -> None:
    """S-52a-r: an ``options_json``/``schema_and_sets``/``t_on`` section in a recorded bundle
    retires without checks -- S-59r re-authors the bundle; the check requires only what still
    shapes the run. The retired ``seeds`` node retires the same way (the post-freeze change record):
    present in the bundle with values that differ from the harness's labels, and read by
    nothing. A residual ``primary``/``challenger`` designation is tolerated beside the governing
    leg and read by nothing (it cannot satisfy the check -- see
    ``test_a_legacy_two_model_designation_cannot_satisfy_the_check``). An inputs
    configuration body that carries a retired parameter is refused, never silently ignored (the
    parametrised refusals above cover it)."""

    def mutate(document: dict[str, Any]) -> None:
        document.update(
            {
                "options_json": {"options": {"num_predict": 16}, "think": {"x": True}},
                "schema_and_sets": {"policy_decision_format_sha256": {"value": "0" * 64}},
                "designation_t_on": {"x": "medium"},
                "seeds": {"S1": {"value": "20261128"}, "S2": {"value": "20261129"}},
            }
        )
        document["designation"]["primary"] = {"model_tag": "legacy:1b", "sha256_digest": "9" * 64}
        document["designation"]["challenger"] = {
            "model_tag": "legacy:2b",
            "sha256_digest": "8" * 64,
        }

    inputs, manifest_sha = _bundle_inputs(tmp_path, dict(BUNDLE_DIGESTS), mutate=mutate)
    # The original recorded sha covers the mutated bytes (the mutation happens before hashing),
    # so reaching a pass means the retired sections were indeed not checked.
    check_freeze_bundle(inputs, manifest_sha256=manifest_sha, digests=dict(BUNDLE_DIGESTS))


def test_a_bundle_that_is_absent_or_changed_after_it_was_recorded_is_refused(
    tmp_path: Path,
) -> None:
    inputs, manifest_sha = _bundle_inputs(tmp_path, dict(BUNDLE_DIGESTS))
    assert inputs.bundle_path is not None
    inputs.bundle_path.write_bytes(inputs.bundle_path.read_bytes() + b" ")
    with pytest.raises(RunnerRefused) as caught:
        check_freeze_bundle(inputs, manifest_sha256=manifest_sha, digests=dict(BUNDLE_DIGESTS))
    assert caught.value.reason_code == "freeze_bundle_sha_mismatch"
    inputs.bundle_path.unlink()
    with pytest.raises(RunnerRefused) as caught:
        check_freeze_bundle(inputs, manifest_sha256=manifest_sha, digests=dict(BUNDLE_DIGESTS))
    assert caught.value.reason_code == "freeze_bundle_not_recorded"


def test_the_real_freeze_bundle_matches_the_live_shipped_assets(tmp_path: Path) -> None:
    """S-59 recorded the C26v1 bundle by one route; this test re-derives the shipped assets and
    requires the recorded values to equal them (so no shipped asset can change silently).

    Live on the working tree since S-53a-r round 2 (the post-freeze change record): the check now
    reads the seam bundle shape, so the recorded bundle must pass it. The bundle lives under
    ``artifacts/``, which is gitignored, so inside a ``git archive`` export the run directory is
    absent and the environmental skip below fires -- this test's catch is S-60's working-tree
    suite, not S-61c-r's export run."""
    rh1 = Path(__file__).resolve().parents[5]
    bundle_paths = sorted(
        p
        for p in rh1.glob("artifacts/runs/*m1-database-triage/freeze/C26v1_classifier_bundle.json")
        if p.is_file()
    )
    if not bundle_paths:
        pytest.skip("the run directory is not present")
    bundle = bundle_paths[-1]
    sha = hashlib.sha256(bundle.read_bytes()).hexdigest()
    document = _document(freeze_bundle={"path": str(bundle), "sha256": sha})
    manifest = load_manifest(MANIFEST_GATE)
    inputs = load_inputs(_write(tmp_path, document), NAME)
    check_freeze_bundle(inputs, manifest_sha256=manifest.sha256, digests=dict(MODEL_PINS))


# ---------------------------------------------------------------------------- pins and assembly


def test_the_pinned_digests_are_the_ones_the_run_ledger_records() -> None:
    """The governing leg's digest is the pulled build the run record records (a recorded decision;
    N1).

    Re-pointed by the S-53a-r addendum: ``pulls/pins.md`` carries the retired two-model pulls of
    a recorded decision and has no 35b row, so the authoritative on-record digest for
    ``autotrust-jev:35b`` is the run record's -- where the freeze resolved the full digest. The
    retired pulls file is
    never edited to fit the re-point."""
    repo = Path(__file__).resolve().parents[5]
    ledger = next(repo.glob("artifacts/runs/*m1-database-triage/ledger.md"), None)
    if ledger is None:
        pytest.skip("the run directory is not present")
    text = ledger.read_text(encoding="utf-8")
    for digest in MODEL_PINS.values():
        assert digest in text


def test_the_two_manifests_and_the_fixtures_exist_and_are_the_right_split(tmp_path: Path) -> None:
    assert MANIFEST_GATE.parent == CLASSIFIER_EVALS and FIXTURES_FILE.parent == CLASSIFIER_EVALS
    assert {m.split for m in load_manifest(MANIFEST_GATE)} == {"gate"}
    # the directory's canary_ids.json names gate members: the plain loader cannot load dev
    with pytest.raises(RunnerRefused) as caught:
        load_manifest(MANIFEST_DEV)
    assert caught.value.reason_code == "manifest_canary_id_unknown"
    dev = load_manifest_for(MANIFEST_DEV, mode="dev", scratch=tmp_path)
    assert {m.split for m in dev} == {"dev"} and dev.canary_ids == ()
    assert load_manifest_for(MANIFEST_GATE, mode="gate", scratch=tmp_path).canary_ids


def test_keep_alive_text_becomes_seconds() -> None:
    assert duration_seconds("5m") == 300.0
    assert duration_seconds("30s") == 30.0
    assert duration_seconds("1h") == 3600.0
    for bad in ("", "5", "5 m", "-1m", "5d", "m5"):
        with pytest.raises(RunnerRefused):
            duration_seconds(bad)


def test_the_host_layer_overrides_the_profile_the_tag_and_both_pins(tmp_path: Path) -> None:
    overrides = host_layer_overrides(
        tag=PRIMARY_TAG, digest="a" * 64, embedding_digest="b" * 64, data_dir=tmp_path
    )
    assert overrides == {
        "deployment.profile": "bare_host",
        "deployment.data_dir": str(tmp_path),
        "models.classifier.tag": PRIMARY_TAG,
        "models.classifier.digest": "sha256:" + "a" * 64,
        "models.embedding.digest": "sha256:" + "b" * 64,
    }
    with pytest.raises(RunnerRefused):
        host_layer_overrides(
            tag=PRIMARY_TAG, digest="short", embedding_digest="b" * 64, data_dir=tmp_path
        )


# ------------------------------------------- the sink kinds not applicable (S-65a, route (b))


def _host_sink_set(
    tmp_path: Path, not_applicable: tuple[str, ...] = HOST_ONLY_NOT_APPLICABLE
) -> NotApplicableSinkSet:
    """The host assembly's shape as a fixture: five tree kinds plus a not-applicable declaration,
    and no stream or container-log member -- the bare-host path has none."""
    for name in ("data", "staging", "recordings", "receiver", "records"):
        (tmp_path / name).mkdir(parents=True, exist_ok=True)
    return NotApplicableSinkSet.for_run(
        tmp_path / "data",
        staging=tmp_path / "staging",
        recordings=tmp_path / "recordings",
        receiver=tmp_path / "receiver",
        harness_records=tmp_path / "records",
        not_applicable=not_applicable,
    )


def test_a_host_only_scan_neither_raises_nor_claims_the_declared_kinds(tmp_path: Path) -> None:
    """The S-65a void fixture: pre-fix, the host assembly built ``M1SinkSet.for_run`` with no
    ``streams=`` and no declaration, so the canary limb's full scan raised
    ``coverage_incomplete: stream, container_log`` after 1h44m of scored calls. Post-fix the
    construction-time declaration scopes the two kinds the bare-host shape cannot produce; the
    scan still runs over every member it has and still counts the planted token."""
    sink_set = _host_sink_set(tmp_path)
    assert sink_set.not_applicable == ("stream", "container_log")
    token = "d" * 32
    before = sink_set.snapshot()
    (tmp_path / "data" / "ledger.db").write_bytes(token.encode("ascii"))
    result = scan_token(sink_set, before, token)
    assert result["missing_kinds"] == ["stream", "container_log"]
    assert result["matches_total"] == 1


def test_a_producible_kind_the_scan_lacks_still_refuses(tmp_path: Path) -> None:
    """The declaration cannot become a universal escape: a container-based path declares nothing
    (its harness does capture streams and logs), and a host path may declare only what its shape
    truly cannot produce -- in both, a missing producible kind (here ``container_log``) raises
    ``coverage_incomplete`` exactly as it did pre-fix."""
    for declared in ((), ("stream",)):
        sink_set = _host_sink_set(tmp_path, not_applicable=declared)
        before = sink_set.snapshot()
        with pytest.raises(ValueError) as caught:
            scan_token(sink_set, before, "d" * 32)
        message = str(caught.value)
        assert message.startswith("coverage_incomplete")
        assert "container_log" in message


def test_a_declared_kind_that_in_fact_shows_up_contradicts_the_shape(tmp_path: Path) -> None:
    """A kind declared not applicable that materialises anyway is a lie about the shape: it
    refuses at ``with_streams``, and a declaration that names a member the set already holds
    refuses at construction."""
    sink_set = _host_sink_set(tmp_path, not_applicable=("stream", "container_log"))
    with pytest.raises(ValueError, match=r"not_applicable_kind_present: stream"):
        sink_set.with_streams([BytesSink("captured", "stream", b"")])
    with pytest.raises(ValueError, match=r"not_applicable_kind_present: receiver"):
        _host_sink_set(tmp_path, not_applicable=("receiver", "container_log"))


def test_a_declaration_naming_no_required_kind_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match=r"not_applicable_kind_unknown: spool"):
        _host_sink_set(tmp_path, not_applicable=("spool",))


def test_with_streams_keeps_the_declaration_and_scans_the_added_bytes(tmp_path: Path) -> None:
    """``run.canary_limb`` adds the run's streams before scanning; the wrapper must survive that
    in both directions: the declaration stays scoped, and the genuinely captured bytes are
    scanned (a stream holding no token adds zero matches)."""
    sink_set = _host_sink_set(tmp_path, not_applicable=("container_log",))
    token = "d" * 32
    before = sink_set.snapshot()
    (tmp_path / "data" / "ledger.db").write_bytes(token.encode("ascii"))
    added = sink_set.with_streams([BytesSink("captured", "stream", b"clean-" + b"x" * 8)])
    assert isinstance(added, NotApplicableSinkSet)
    result = scan_token(added, before, token)
    assert result["missing_kinds"] == ["container_log"]
    assert result["matches_total"] == 1


# ------------------------------------- the opened run (the note-token defect, attempt 2)


def test_the_sink_note_is_the_declaration_as_a_token() -> None:
    """The shipped note constant IS the declaration as a token (attempt 2 died at
    ``record_field_invalid: note.value`` on a 336-character prose sentence under this name):
    this pin re-writes the shipped constant through the records token rule, and requires it to
    equal the ``+``-joined declaration so the note cannot drift from ``HOST_ONLY_NOT_
    APPLICABLE``. The fully driven fixture lives in
    ``tests/proving/pt10/test_pt10_run_assembly.py`` -- the cases package carries the S-53a
    network guard, whose lookup refusal cannot be crossed by real ``http.client`` reads even
    against a loopback port; that package's rule is honoured by construction there instead."""
    assert _NOT_APPLICABLE_NOTE == "+".join(HOST_ONLY_NOT_APPLICABLE)
    event_line(
        "note",
        {"run_id": "r65abnote1", "name": "sinks_not_applicable", "value": _NOT_APPLICABLE_NOTE},
    )
