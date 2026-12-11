"""The bounded mapping pass: exact-label, inert model proposals, activation and the stats (V10)."""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path

import pytest
from mapping_support import PUBLICATION_ID, World, make_world, term

from martes.audit import AuditKeyMissing, AuditWriter, read_rows
from martes.contracts.paper_vocabulary import VocabularyTerm
from martes.contracts.term_mapping import TermMapping
from martes.mapping.activation import effective_views
from martes.mapping.core import unit_local
from martes.mapping.errors import MappingRefused
from martes.mapping.log import append_mapping, mapping_log_head, revoke_mapping
from martes.mapping.mapping_pass import MappingPassResult, run_mapping_pass
from martes.mapping.query import cross_paper_answer
from martes.obs import run_scope
from martes.obs.counters import counters_delta, counters_snapshot, series_total
from martes.state.publication_schema import (
    VocabularyStats,
    read_vocabulary_stats,
    write_vocabulary_stats,
)
from martes.state.term_mapping_schema import (
    TermMappingRow,
    append_term_mapping,
    read_term_mappings,
)

RUN_ID = "mapping1"


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    built = make_world(tmp_path)
    try:
        yield built
    finally:
        built.database.close()


def _exact_entry(source_term_id: str, target_ref: str) -> TermMapping:
    return TermMapping.model_validate(
        {
            "source_term_id": source_term_id,
            "target_kind": target_ref.split(":", 1)[0],
            "target_ref": target_ref,
            "relation": "exact",
            "status": "exact_label",
            "evidence_kind": "label_equality",
            "origin_publication": PUBLICATION_ID,
            "scope": "global",
            "confirmed_for": [PUBLICATION_ID],
        }
    )


def _proposal(source_term_id: str, target_ref: str) -> TermMapping:
    return TermMapping.model_validate(
        {
            "source_term_id": source_term_id,
            "target_kind": "property",
            "target_ref": target_ref,
            "relation": "exact",
            "status": "mapped_core",
            "evidence_kind": "model_proposal",
            "origin_publication": PUBLICATION_ID,
            "scope": "global",
            "confirmed_for": [],
        }
    )


def _pass(
    world: World,
    terms: Sequence[VocabularyTerm],
    proposals: Iterable[TermMapping] = (),
) -> MappingPassResult:
    with run_scope(RUN_ID):
        return run_mapping_pass(
            world.database,
            world.audit,
            publication_id=PUBLICATION_ID,
            terms=terms,
            proposals=proposals,
        )


def test_an_exact_label_appends_one_audited_entry_and_sets_the_digest(world: World) -> None:
    units = term("unit", "eV")
    result = _pass(world, [units])

    assert len(result.appended) == 1
    appended = result.appended[0].row
    assert (appended.status, appended.evidence_kind) == ("exact_label", "label_equality")
    assert appended.target_ref == "unit:" + unit_local("eV")
    # The audit row and the state row are the same append; the digest is the audit head.
    (audit_row,) = read_rows(world.database, world.key, kind="term_mapping")
    assert audit_row.row_hash == result.mapping_digest
    assert dict(audit_row.fields) == {
        "term_id": units.term_id,
        "target_kind": "unit",
        "target_ref": appended.target_ref,
        "relation": "exact",
        "status": "exact_label",
        "entry_seq": 1,
    }
    assert mapping_log_head(world.database, world.key) == result.mapping_digest
    assert result.stats == VocabularyStats(1, 0, 0, 0)


def test_an_unmappable_term_returns_in_unmapped_and_is_never_appended(world: World) -> None:
    weird = term("predicate", "fancy metric")
    result = _pass(world, [weird])

    assert result.appended == ()
    assert [entry.term_id for entry in result.unmapped] == [weird.term_id]
    assert result.unmapped[0].reason == "no_active_mapping"
    assert read_rows(world.database, world.key, kind="term_mapping") == []
    assert result.stats.unmapped_count == 1


def test_a_model_proposal_is_appended_inert_and_the_term_stays_unmapped(world: World) -> None:
    metric = term("predicate", "capacity")
    proposal = _proposal(metric.term_id, "property:specific_capacity")
    result = _pass(world, [metric], proposals=(proposal,))

    (appended,) = result.appended
    assert (appended.row.status, appended.row.evidence_kind) == ("mapped_core", "model_proposal")
    view = effective_views([appended.row], PUBLICATION_ID)[metric.term_id]
    assert view.active_target is None
    answer = cross_paper_answer(
        world.database,
        world.graph,
        publication_id=PUBLICATION_ID,
        terms=[metric],
        rows=[appended.row],
    )
    assert answer.mapped == ()
    assert [entry.reason for entry in answer.unmapped] == ["no_active_mapping"]
    assert result.stats.unmapped_count == 1


def test_the_three_mapping_stats_are_rewritten_after_a_pass(world: World) -> None:
    write_vocabulary_stats(world.database, PUBLICATION_ID, VocabularyStats(0, 0, 0, 0))
    mapped = term("unit", "eV")
    unmapped = term("predicate", "fancy metric")
    result = _pass(world, [mapped, unmapped])

    assert result.stats == VocabularyStats(2, 1, 0, 0)
    assert read_vocabulary_stats(world.database, PUBLICATION_ID) == result.stats


def test_a_second_active_target_for_one_term_is_refused(world: World) -> None:
    mapped = term("class", "material")
    with run_scope(RUN_ID):
        append_mapping(world.database, world.audit, _exact_entry(mapped.term_id, "class:Material"))
        with pytest.raises(MappingRefused) as caught:
            append_mapping(
                world.database, world.audit, _exact_entry(mapped.term_id, "class:Publication")
            )
    assert caught.value.reason_code == "conflicting_active_mapping"
    assert len(read_rows(world.database, world.key, kind="term_mapping")) == 1


def test_a_term_whose_id_is_not_its_own_derivation_is_refused(world: World) -> None:
    impostor = VocabularyTerm.model_validate(
        {
            **term("unit", "eV").model_dump(mode="json"),
            "term_id": "trm_" + "f" * 32,
        }
    )
    result = _pass(world, [impostor])
    assert result.appended == ()
    assert [refusal.reason for refusal in result.refused] == ["term_identity_mismatch"]
    assert result.stats.append_refused_count == 1


def test_revocation_appends_a_refused_entry_and_deactivates_the_term(world: World) -> None:
    units = term("unit", "eV")
    result = _pass(world, [units])
    target_ref = result.appended[0].row.target_ref
    with run_scope(RUN_ID):
        revoked = revoke_mapping(
            world.database,
            world.audit,
            source_term_id=units.term_id,
            target_kind="unit",
            target_ref=target_ref,
            origin_publication=PUBLICATION_ID,
        )
    assert revoked.row.status == "refused"
    answer = cross_paper_answer(
        world.database, world.graph, publication_id=PUBLICATION_ID, terms=[units]
    )
    assert answer.mapped == ()
    assert [entry.reason for entry in answer.unmapped] == ["no_active_mapping"]


def test_a_pass_never_re_grants_a_human_revoked_term(world: World) -> None:
    """F1 red-on-remove: a revoked term is skipped and its bucket names ``revoked``.

    An append -> revoke -> pass probe. Without the revoked-view skip in the append loop, the
    automatic pass re-appends an active ``exact_label`` over the refusal (the effective view's
    latest entry flips back to ``exact_label``); the log would read ``[exact_label, refused,
    exact_label]``. Remove the ``view.revoked`` guard and this test finds a re-grant.
    """
    units = term("unit", "eV")
    first = _pass(world, [units])
    target_ref = first.appended[0].row.target_ref
    with run_scope(RUN_ID):
        revoke_mapping(
            world.database,
            world.audit,
            source_term_id=units.term_id,
            target_kind="unit",
            target_ref=target_ref,
            origin_publication=PUBLICATION_ID,
        )

    second = _pass(world, [units])

    assert second.appended == ()
    assert [entry.reason for entry in second.unmapped] == ["revoked"]
    # The log is still the two explicit entries; no third automatic active entry was appended.
    rows = read_term_mappings(world.database)
    assert [row.status for row in rows] == ["exact_label", "refused"]
    view = effective_views(rows, PUBLICATION_ID)[units.term_id]
    assert view.revoked is True
    assert view.active_target is None


def test_the_mapping_counters_move_with_the_pass(world: World) -> None:
    """FU-M3-86 red-on-remove: the unmapped and conflicted counters carry the persisted numbers."""
    before = counters_snapshot()
    _pass(world, [term("unit", "eV"), term("predicate", "fancy metric")])
    delta = counters_delta(before, counters_snapshot())

    assert series_total(delta, "vocabulary_unmapped_count") == 1
    assert series_total(delta, "vocabulary_conflicted_count") == 0


def test_a_conflicted_fold_moves_the_conflicted_counter(world: World) -> None:
    units = term("unit", "eV")
    for target_ref in ("property:band_gap", "property:density"):
        append_term_mapping(
            world.database,
            TermMappingRow(
                source_term_id=units.term_id,
                target_kind="property",
                target_ref=target_ref,
                relation="exact",
                status="exact_label",
                evidence_kind="label_equality",
                created_at="2026-12-10T00:00:00Z",
                origin_publication=PUBLICATION_ID,
            ),
        )
    before = counters_snapshot()
    _pass(world, [units])
    delta = counters_delta(before, counters_snapshot())

    assert series_total(delta, "vocabulary_conflicted_count") == 1


def test_an_append_refusal_moves_the_append_refused_counter(world: World) -> None:
    impostor = VocabularyTerm.model_validate(
        {**term("unit", "eV").model_dump(mode="json"), "term_id": "trm_" + "f" * 32}
    )
    before = counters_snapshot()
    _pass(world, [impostor])
    delta = counters_delta(before, counters_snapshot())

    assert series_total(delta, "mapping_append_refused_count", reason="term_identity_mismatch") == 1


def test_two_active_targets_are_conflicted_and_excluded_from_answers(world: World) -> None:
    # The fold-integrity net: a bug that bypassed the append guard leaves two active targets.
    units = term("unit", "eV")
    for target_ref in ("property:band_gap", "property:density"):
        append_term_mapping(
            world.database,
            TermMappingRow(
                source_term_id=units.term_id,
                target_kind="property",
                target_ref=target_ref,
                relation="exact",
                status="exact_label",
                evidence_kind="label_equality",
                created_at="2026-12-10T00:00:00Z",
                origin_publication=PUBLICATION_ID,
            ),
        )
    result = _pass(world, [units])
    assert result.appended == ()
    assert result.conflicted == (units.term_id,)
    assert result.stats.conflicted_count == 1
    answer = cross_paper_answer(
        world.database, world.graph, publication_id=PUBLICATION_ID, terms=[units]
    )
    assert answer.mapped == ()
    assert [entry.reason for entry in answer.unmapped] == ["conflicted"]


def test_a_paper_term_can_never_be_a_mapping_target(world: World) -> None:
    metric = term("predicate", "capacity")
    proposal = _proposal(metric.term_id, "property:trm_" + "a" * 32)
    result = _pass(world, [metric], proposals=(proposal,))
    assert result.appended == ()
    assert [refusal.reason for refusal in result.refused] == ["target_not_core"]
    assert result.stats.append_refused_count == 1


def test_a_failed_audit_append_rolls_the_state_row_back(world: World) -> None:
    """V10 witness: the state row and the audit row are one transaction.

    ``append_mapping`` writes the ``term_mappings`` row and its closed ``term_mapping`` audit row
    inside one savepoint-nested transaction. A keyless writer fails closed at ``audit.append``;
    the exception must roll the state row back rather than leave an unaudited entry. Red-on-remove:
    drop the shared transaction (append the state row outside it) and this test finds a row.
    """
    keyless = AuditWriter(world.database, None)
    units = term("unit", "eV")

    with run_scope(RUN_ID), pytest.raises(AuditKeyMissing):
        append_mapping(
            world.database, keyless, _exact_entry(units.term_id, "unit:" + unit_local("eV"))
        )

    assert read_term_mappings(world.database) == []


def test_every_append_writes_exactly_one_keyed_audit_row(world: World) -> None:
    result = _pass(world, [term("unit", "eV"), term("condition", "temperature")])
    assert len(result.appended) == 2
    rows = read_rows(world.database, world.key, kind="term_mapping")
    assert [int(row.fields["entry_seq"]) for row in rows] == [1, 2]
    assert rows[-1].row_hash == result.mapping_digest


def test_a_re_run_does_not_duplicate_an_already_active_mapping(world: World) -> None:
    units = term("unit", "eV")
    first = _pass(world, [units])
    second = _pass(world, [units])
    assert len(first.appended) == 1
    assert second.appended == ()
    assert len(read_rows(world.database, world.key, kind="term_mapping")) == 1
