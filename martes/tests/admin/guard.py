"""The SEC-R4-02 delete guard, point one of two (plan A13; v6 C2; the driver's hard constraint).

A tag may be deleted only if **every** check below holds; the first that fails is the reported
reason, and the tag is not deleted:

1. ``name_not_test_tag`` -- the name is ``martes-test-<run id>-<hex>`` (fullmatch, ASCII);
2. ``not_in_manifest`` -- some session manifest lists it (the manifest is a hint: necessary,
   never sufficient);
3. ``creation_record_missing`` / ``_ambiguous`` / ``_invalid`` / ``repoint_history_invalid`` --
   the chain-verified history of the name is accepted (``admin.record``: one creation row, then
   only same-run re-point rows that each continue from the digest before them);
4. ``run_id_mismatch`` -- the name fullmatches ``^martes-test-<run_id>-[0-9a-f]+$`` with the run id
   **taken from that row** (a name carrying another run's id is refused);
5. ``tag_absent`` / ``tag_list_ambiguous`` -- the current model list holds exactly one entry for
   it, and no differently-cased conflicting entry;
6. ``digest_unverifiable`` / ``digest_mismatch`` -- that entry's current digest is 64 hex and
   equals the **latest** digest of that history (the creation digest, or the last re-point's).

The inputs are data the caller has just read (the chain-verified records, the manifest names,
a fresh listing). There is no option, override or "force" parameter: nothing a caller passes
can turn a refusal into a deletion. A chain that does not verify or a list that cannot be read
never reaches this function as data; the client turns those into refusals before it is called.

**SEC-R4-02b -- the orphan rule, a separate function.** ``check_orphan_delete`` sits BESIDE
``check_delete`` (no new parameter on either, no shared decision code): a name with **zero** chain
rows of any kind may be deleted only when all five of these hold (G1-a9 §A.1):

1. the name fullmatches ``^martes-test-<run_id>-[0-9a-f]+$`` and the run id it embeds equals the
   run id of the manifest that lists it;
2. exactly one manifest lists it (necessary, never sufficient);
3. no row of **any kind** in the chain names it (``chain_tag_names`` from
   ``admin.record.read_chain_tag_names``: unfiltered, all-or-nothing, unverified);
4. exactly one listing entry for it, with no case-variant conflict and a usable 64-hex digest;
5. that digest equals the live digest of a member of ``COPY_SOURCES | DRILL_SOURCES``, read from
   the fresh listing at decision time -- never from the manifest, never a stored value.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass

from admin.errors import AdminRefused
from admin.listing import TagEntry, find_entry
from admin.names import COPY_SOURCES, DRILL_SOURCES, run_id_of, tag_name_pattern
from admin.record import CreationIndex, CreationRecord

__all__ = [
    "GUARD_PASSED",
    "GuardDecision",
    "check_delete",
    "check_orphan_delete",
    "refusal",
]

GUARD_PASSED = "guard_passed"


@dataclass(frozen=True)
class GuardDecision:
    """The guard's verdict on one name. ``allowed`` is True only with ``guard_passed``.

    ``audit_recorded`` is meaningful only after the client has *carried out* an allowed delete:
    it is False when the daemon deleted the tag but the chained ``test_tag_deleted`` row (FU-M0-51)
    could not be written, which the caller must report. It never changes ``allowed``.
    """

    tag_name: str
    allowed: bool
    reason_code: str
    record: CreationRecord | None = None
    audit_recorded: bool = True


def refusal(tag_name: object, reason_code: str) -> GuardDecision:
    shown = tag_name if isinstance(tag_name, str) else repr(type(tag_name))
    return GuardDecision(tag_name=shown, allowed=False, reason_code=reason_code)


def check_orphan_delete(
    tag_name: object,
    *,
    manifests: Iterable[tuple[str, Iterable[str]]],
    chain_tag_names: Collection[str],
    listing: Iterable[TagEntry],
) -> GuardDecision:
    """Decide whether ``tag_name`` may be deleted under SEC-R4-02b (the orphan rule).

    Data only, exactly like ``check_delete``: it reads neither the chain nor the daemon and has
    no override. It shares no decision code with ``check_delete`` -- the two points stay
    independent, so one defect cannot open both. ``manifests`` is each manifest's
    ``(run id, names)``; ``chain_tag_names`` is every name any chain row names.
    """
    run = run_id_of(tag_name)
    if run is None or not isinstance(tag_name, str):
        return refusal(tag_name, "name_not_test_tag")
    listed_by = sorted({manifest_run for manifest_run, names in manifests if tag_name in names})
    if not listed_by:
        return refusal(tag_name, "not_in_manifest")
    if len(listed_by) > 1:
        return refusal(tag_name, "orphan_in_multiple_manifests")
    manifest_run = listed_by[0]
    if manifest_run != run:
        return refusal(tag_name, "run_id_mismatch")
    try:
        pattern = tag_name_pattern(manifest_run)
    except AdminRefused:
        return refusal(tag_name, "run_id_mismatch")
    if pattern.fullmatch(tag_name) is None:
        return refusal(tag_name, "run_id_mismatch")
    if tag_name in chain_tag_names:
        return refusal(tag_name, "orphan_chain_rows_present")
    entries = tuple(listing)
    try:
        entry = find_entry(entries, tag_name)
    except AdminRefused as error:
        return refusal(tag_name, error.reason_code)
    if entry is None:
        return refusal(tag_name, "tag_absent")
    if entry.digest is None:
        return refusal(tag_name, "digest_unverifiable")
    try:
        anchors = _source_digests(entries)
    except AdminRefused as error:
        return refusal(tag_name, error.reason_code)
    if entry.digest not in anchors:
        return refusal(tag_name, "digest_mismatch")
    return GuardDecision(tag_name=tag_name, allowed=True, reason_code=GUARD_PASSED)


def _source_digests(listing: Iterable[TagEntry]) -> frozenset[str]:
    """The live digests of the copy and drill sources that are listed now.

    ``COPY_SOURCES | DRILL_SOURCES`` (G1-a9 §A.2(ii)): ``COPY_SOURCES`` alone misses the drill's
    create source (``names.py:57,69``), and ``DRILL_SOURCES`` alone misses the M0 copy sources,
    which can orphan too. A source listed without a usable digest contributes nothing; if no
    source yields one the anchor set is empty and every orphan delete refuses (fail closed).
    """
    entries = tuple(listing)
    digests: set[str] = set()
    for source in sorted(COPY_SOURCES | DRILL_SOURCES):
        entry = find_entry(entries, source)
        if entry is not None and entry.digest is not None:
            digests.add(entry.digest)
    return frozenset(digests)


def check_delete(
    tag_name: object,
    *,
    records: CreationIndex,
    manifest_names: Iterable[str],
    listing: Iterable[TagEntry],
) -> GuardDecision:
    """Decide whether ``tag_name`` may be deleted. Never raises for a refusal; returns it."""
    if not isinstance(tag_name, str) or run_id_of(tag_name) is None:
        return refusal(tag_name, "name_not_test_tag")
    if tag_name not in frozenset(manifest_names):
        return refusal(tag_name, "not_in_manifest")
    try:
        record = records.lookup(tag_name)
    except AdminRefused as error:
        return refusal(tag_name, error.reason_code)
    try:
        pattern = tag_name_pattern(record.run_id)
    except AdminRefused:
        return refusal(tag_name, "run_id_mismatch")
    if record.tag_name != tag_name or pattern.fullmatch(tag_name) is None:
        return refusal(tag_name, "run_id_mismatch")
    try:
        entry = find_entry(listing, tag_name)
    except AdminRefused as error:
        return refusal(tag_name, error.reason_code)
    if entry is None:
        return refusal(tag_name, "tag_absent")
    if entry.digest is None:
        return refusal(tag_name, "digest_unverifiable")
    if entry.digest != record.digest:
        return refusal(tag_name, "digest_mismatch")
    return GuardDecision(tag_name=tag_name, allowed=True, reason_code=GUARD_PASSED, record=record)
