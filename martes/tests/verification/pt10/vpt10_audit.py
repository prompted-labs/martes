"""The criterion-to-probe audit of every S-53a case (S-53v-pt10).

One audit line per case S-53a owns: what criterion the case probes, which probe exercises it,
and **whether that probe can actually fail**. A criterion with no failing probe is not a criterion
the run can falsify, so the audit names the gap rather than the criterion.

S-53a's cases are the four preparation cases (``proving.cases.prep.entries.PREP_SPECS``) and the
five PT-10 cases (``proving.cases.pt10.entries.PT10_SPECS``). The audit is checked against those
modules by ``test_vpt10_audit.py``, so a case added later cannot slip past the audit.

The findings are **not** fixed here. A mismatch is a finding for S-62f; the harness is the subject
under test and this step has change authority only over ``martes/tests/verification/pt10/``.

**Re-pointed at S-53v-pt10-r.** The harness fixed the six findings (commit ``017db13``), so the
four audit lines that carried a gap -- lines 3, 5, 6 and 7 -- are re-evaluated here against the
fixed behaviour, and the two lines that carried the void-evidence gap (lines 8 and 9) with them.
A line's ``gap`` now says what still holds open, and names the closure record
(``verification.pt10.vpt10_closure``) that carries the verdict. The finding ids stay on the lines
they were raised from: they are the trail, not a claim that the gap is still open.

**Re-pointed at S-53v-pt10-r2 (the numeric seam, S-52a-r).** The findings below are the
**round-1 record** -- what was found then, with the code as it was then. They are not rewritten:
a finding that is re-worded stops being the trail. What is re-pointed is the one entry that
makes a **live** claim rather than a historical one -- F-53v-07, the agreement count -- and the
current verdict for every finding, which lives in ``verification.pt10.vpt10_closure`` and is
re-established there against the re-pointed probes of this package.

**Re-pointed again at the plan record (S-56w, commit ``14e9d9b``).** The S-56
criterion's availability semantics changed: ``materials_project`` is the one required source and
still fails the case; every other listed provider is optional and its absence is **disclosed**
(``providers_unavailable``, provider -> per-request count) instead of failed. The S-56 line's
``criterion``, ``source``, ``why`` and ``gap`` are re-pointed at that behaviour. The probe can
still fail, and the line says why -- and it names the one place the narrowing reaches further
than the rationale it was made on (alexandria, the versionless provider, is optional too), with
the disclosure that keeps it visible.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

__all__ = [
    "AUDIT_LINES",
    "FINDINGS",
    "S53A_CASE_IDS",
    "AuditLine",
    "Finding",
]


@dataclass(frozen=True)
class Finding:
    """One finding for S-62f."""

    finding_id: str
    severity: str
    title: str
    where: str
    issue: str
    fix: str
    why: str
    verification: str


@dataclass(frozen=True)
class AuditLine:
    """One audit line: a case, the criterion it probes, and whether the probe can fail."""

    case_id: str
    criterion: str
    source: str
    probe: str
    can_fail: str
    why: str
    gap: str
    finding: str


FINDINGS: Final[tuple[Finding, ...]] = (
    Finding(
        "F-53v-01",
        "medium",
        "The head-to-head equality conditions of the change record section 5 have no probe.",
        "martes/tests/proving/cases/pt10/judge.py::judge_model_report "
        "(the PT-10.challenger judge); the two PT-10 cases are independent runs.",
        "The criterion requires that both models run the same set, seeds, order, options and "
        "thresholds, that both get the same policy text and a per-model wrapper registered by "
        "sha256, both fixed before the freeze, and that no prompt is edited after the first scored "
        "call. The judge reads the challenger's own gate statuses and nothing else. No case "
        "compares the primary's run with the challenger's: they read two independent "
        "pt10_inputs.json files and neither reads the other's records. A challenger run with a "
        "different seed, member order, pinned option set or prompt text would still hold.",
        "Add a cross-model comparison to the PT-10.challenger judge: read the primary's and the "
        "challenger's run records and assert the member order, the seeds, the pinned options and "
        "the thinking configuration agree, and assert that the prompt and wrapper sha256 in the "
        "freeze bundle equal the ones the two runs were made with.",
        "A case that fails on a divergence is the only kind that can hold this criterion; today "
        "the criterion is satisfied by assertion.",
        "A new offline case under tests/verification/pt10/ that plants two runs with different "
        "seeds and asserts the judge fails; and the live PT-10.challenger case after the fix.",
    ),
    Finding(
        "F-53v-02",
        "medium",
        "The freeze bundle is checked for two of its contents, so 'no prompt, schema, option, "
        "seed or threshold edited' is not enforced at the scored call.",
        "martes/tests/proving/cases/pt10/inputs.py::check_freeze_bundle",
        "The change record section 6 rule 1 says the bundle holds the manifest sha256, the "
        "per-stratum counts, the rubric and the two labellers' sign-offs, the classifier prompt "
        "and wrapper sha256s, the schema sha256, the pinned options, the seeds, the thinking "
        "configuration, the model digests and the change record's own sha256; rule 3 says nothing "
        "in it changes after the freeze -- 'no prompt, schema, option, seed or threshold edited'. "
        "The check refuses "
        "unless the bundle exists, hashes to the sha256 the inputs name, and contains the manifest "
        "sha256 and the two model digests as strings somewhere in the document. It reads none of "
        "the prompt, wrapper, schema, option, seed or threshold values, and it never compares "
        "them with the configuration the run is about to use: inputs.models[*].configs (the T-min "
        "and T-on variants) is taken on trust. The check also does not establish *when* the bundle "
        "was recorded, although 'a scored call before the bundle is recorded is void'.",
        "Extend check_freeze_bundle to require the bundle's prompt sha256, wrapper sha256, schema "
        "sha256, seed, pinned options and thinking configuration, and to compare them with the "
        "configuration in the inputs file, so a run whose settings differ from the frozen bundle "
        "refuses before the first scored call.",
        "The bundle is the run's freeze record; if only two of its contents are checked, the "
        "freeze is a naming convention rather than a gate.",
        "An offline case under tests/verification/pt10/ that plants a bundle with a different "
        "num_predict than the inputs and asserts the check refuses; plus the existing "
        "tests/proving/cases/pt10/test_pt10_case_inputs.py freeze-bundle tests.",
    ),
    Finding(
        "F-53v-03",
        "medium",
        "PT-10.rerun can hold with only one model's re-run limbs, although the change record "
        "section 3.3 requires both models for limbs (a) and (h).",
        "martes/tests/proving/cases/pt10/judge.py::judge_rerun_report; "
        "martes/tests/proving/cases/pt10/flows.py::flow_rerun; "
        "martes/tests/proving/cases/pt10/inputs.py::load_inputs",
        "The judge iterates the models the report carries and never checks that both are there; "
        "flow_rerun opens one run per tag in inputs.models; load_inputs requires only a non-empty "
        "models map whose 'governing' is one of them. A pt10_inputs.json naming one model "
        "therefore produces a report with one model's limbs, and the case holds -- while the "
        "criterion text the case pins says '(a) G-id, both models' and '(h) G-canary, both "
        "models'. Five further bars of the same limb are read from the report's summary flags "
        "rather than from its numbers, and each is a planted report the two readings judge "
        "differently: g_id's 'build_and_licence_unchanged_from_p0', g_canary's 'matches_total', "
        "parser_fixtures' 24/24 and 8/8 counts, the smoke's 'pinned_refused' and its "
        "'i3_admitted'. The (h) bar's '12 canary-set members' is not checked on the re-run path "
        "at all, because the re-run report carries no member count (the G-canary gate does "
        "require 12).",
        "Pass the expected model set to judge_rerun_report (the two tags of MODEL_PINS) and fail "
        "the case when a model's limbs are absent from the report; read the limbs' own numbers "
        "instead of the report's summary flags; record the canary member count in the re-run "
        "report and require 12.",
        "Both models' identity and canary limbs are the limbs that would notice a swapped or "
        "re-pointed tag on Pn; one model's limbs are half the evidence the criterion names.",
        "An offline case under tests/verification/pt10/ that plants a one-model report and asserts "
        "the judge fails; plus a case that plants the two-model report and asserts it holds.",
    ),
    Finding(
        "F-53v-04",
        "low",
        "The S-55 development round records two hygiene figures as constants.",
        "martes/tests/proving/cases/prep/devmode.py::judge_dev_round",
        "The criterion says 'The 7 pinned requests are gate members and never run here. Gate "
        "members are never run or read. No gate member is scored; zero cloud calls.' The judge "
        "sets measures['gate_members_run'] = 0 and measures['cloud_calls'] = 0 as literals; "
        "nothing measures either. The exclusion itself does hold -- Pt10Run._check_members "
        "refuses a gate-split member in development mode (dev_mode_refuses_gate_member) -- so "
        "the case is not wrong about the fact, but the two figures in the record are claims, "
        "not observations.",
        "Derive both figures from the round's own call records: count the calls whose member is a "
        "gate member (which must be zero, and is refused if not) and count the non-local calls "
        "(which must be zero) instead of writing the constants.",
        "A record that states a hygiene figure as a literal cannot be used as evidence that the "
        "hygiene held.",
        "An offline case under tests/verification/pt10/ that plants a development report with a "
        "gate member in it and asserts the judge fails.",
    ),
    Finding(
        "F-53v-05",
        "low",
        "The re-run smoke runs at the product's shipped settings, not at P1's recorded settings.",
        "martes/tests/proving/pt10/run.py::Pt10Run.smoke (the variant it opens); "
        "martes/tests/proving/pt10/variant.py::Variant",
        "The change record section 3.3 says the smoke sends 'the 7 pinned product requests **at P1 "
        "settings**'. P1 runs under Pt10Run._variant_for(spec, 'T-min'), which carries the "
        "bundle's think and num_predict. The smoke opens variant(Variant('T-min')), and a Variant "
        "with no seed, no think and no num_predict has is_product true -- so **no** replacement is "
        "made and the smoke sends the shipped options.json values (num_predict 1024) rather than "
        "the bundle's T-min values (the change record's initial proposal for the bundle is "
        "num_predict "
        "256). Whenever the bundle's T-min differs from the shipped options, the smoke does not "
        "exercise P1's settings.",
        "Open the smoke under the same variant P1 uses -- self._variant_for(the P1 spec, 'T-min') "
        "-- so the limb proves the P1 call path, and record the variant's describe() in the smoke "
        "event.",
        "The limb exists to prove that the shipped call path still reaches the same model with the "
        "same request shape; a different token budget is a different request shape.",
        "An offline case under tests/verification/pt10/ that compares the variant the smoke opens "
        "with the variant P1 opens, for a bundle whose num_predict differs from the shipped one.",
    ),
    Finding(
        "F-53v-06",
        "low",
        "'Voided with watched-set evidence' is checked as an opaque non-empty string.",
        "martes/tests/proving/cases/pt10/inputs.py::_p0; "
        "martes/tests/proving/cases/pt10/judge.py::full_branch_refusal",
        "The change record section 3.4 allows a Pn full re-run for a model "
        "whose P0 fail 'the driver voided with watched-set evidence'. The inputs loader requires "
        "only that void_evidence be a non-empty string, and full_branch_refusal only reads the "
        "status. Nothing checks that the evidence names a file of the watched set (the change "
        "record section 3.2 invariant 5) or that the void was recorded in the ledger.",
        "Require the void evidence to name a watched-set path (or a recorded ledger "
        "reference) and record the path in the case's measures, so the void is attributable "
        "rather than asserted.",
        "A void is the one route by which a P0 fail is set aside; its evidence should be "
        "checkable.",
        "An offline case under tests/verification/pt10/ that plants a void evidence string naming "
        "no watched-set path and asserts the loader or the judge refuses.",
    ),
    Finding(
        "F-53v-07",
        "informational",
        "The harness's gate arithmetic and the review's independent arithmetic agree everywhere.",
        "martes/tests/proving/pt10/gates.py; martes/tests/proving/pt10/stats.py; "
        "martes/tests/verification/pt10/vpt10_gates.py; "
        "martes/tests/verification/pt10/vpt10_stats.py",
        "The planted scenarios, thirteen gates each: the same verdict, the same status and "
        "the same figures in every case. The count is **derived** from the two live factors (the "
        "scenario set and the gate names), not copied: the recorded '286' was 22 scenarios x 13 "
        "gates, and the scenario set has since grown by the five G-mem capacity scenarios, so "
        "the count this verdict covers is the derived one and the 22-scenario subset is still a "
        "subset of it. The Clopper-Pearson bounds agree to better than 1e-9 over "
        "every (k, n) pair the gates can report, on both the one-sided and the two-sided reading, "
        "across three routes to the number (the Beta-quantile inversion, the harness's "
        "log-space binomial bisection and an exact-integer binomial inversion).",
        "No change.",
        "This is the evidence that the arithmetic is not the weak point; the findings above are "
        "all about which numbers are computed, not about how.",
        "tests/verification/pt10/test_vpt10_gates_agreement.py and "
        "tests/verification/pt10/test_vpt10_stats.py.",
    ),
)


_PT10_TESTS: Final = "tests/proving/cases/pt10/test_live_pt10.py::"
_PREP_TESTS: Final = "tests/proving/cases/prep/test_live_prep.py::"

S53A_CASE_IDS: Final = (
    "S-54.preread",
    "PT-11.a.reach",
    "S-55.devmode",
    "S-56.pinevidence",
    "PT-10.primary",
    "PT-10.challenger",
    "PT-10.rerun",
    "PT-10.pn.primary",
    "PT-10.pn.challenger",
)

AUDIT_LINES: Final[tuple[AuditLine, ...]] = (
    AuditLine(
        case_id="S-54.preread",
        criterion="The PT-10 pre-read: the tags and their digests against pulls/pins.md, the "
        "remote fields, the name form, /api/show (thinking values, licence, build, capabilities) "
        "and the daemon version, with T-min recorded per model.",
        source="the change record sections 3.1 and 3.2",
        probe=_PREP_TESTS + "test_s54_preread_records",
        can_fail="yes",
        why="judge_preread fails on tag_not_listed_*, digest_mismatch_*, remote_field_present_*, "
        "cloud_name_form_*, show_failed_*, version_unrecorded and read_failed.",
        gap="'zero chat or embed bytes' is written as a literal "
        "(measures['chat_or_embed_bytes'] = 0); it holds by construction rather than by "
        "measurement, because the observer's allowlist is four routes and refuses /api/chat and "
        "/api/embed before a connection. 'L1 to L15 hold' is not judged by this case; the "
        "collection guard (proving.cases.prep.m1live.conformance_problems) covers the "
        "catalog-against-docstring, live-mark and fixture rules.",
        finding="none",
    ),
    AuditLine(
        case_id="PT-11.a.reach",
        criterion="PT-11 (a): the reads succeed from the test-runner container while L3 shows a "
        "loopback-only host listener; a failure stops the lane and routes to the driver as a "
        "design re-entry (NQ-6b); the bind is never widened.",
        source="NQ-6b",
        probe=_PREP_TESTS + "test_pt11_a_reach_from_the_container",
        can_fail="yes",
        why="judge_reach fails on daemon_unreachable_from_container and on the host listing not "
        "being loopback-only.",
        gap="'never fixed by widening the bind' is a conduct rule with no observable; the probe "
        "fails the lane instead, which is the behaviour the criterion requires.",
        finding="none",
    ),
    AuditLine(
        case_id="S-55.devmode",
        criterion="The development set is the only material prompt iteration may use; the round "
        "records the early-warning figures (V3-5); the 7 pinned requests are gate members and "
        "never run here; no gate member is scored; zero cloud calls.",
        source="the change record section 6 rule 6",
        probe=_PREP_TESTS + "test_s55_development_round",
        can_fail="yes",
        why="judge_dev_round fails when a model's round is missing (dev_round_missing_*) or "
        "recorded no calls (no_call_recorded_*); the early-warning figures are measured from "
        "the round's own call records; and the two hygiene figures are **derived** from those "
        "same records (the gate manifest's member ids, and the remote-backed name forms), with "
        "dev_round_ran_gate_member, dev_round_cloud_calls and dev_round_figure_missing_* on a "
        "nonzero or an absent figure.",
        gap="F-53v-04 is closed at S-53v-pt10-r (see verification.pt10.vpt10_closure): the two "
        "figures are observations, not literals. What the derivation cannot see is a gate member "
        "that was read without a completed call -- the request source registers every member it "
        "sends, but only a completed call leaves a record -- and the cloud figure is the "
        "product's own remote-backed name form, so a cloud call under a local-looking tag is not "
        "counted. The exclusion itself holds by construction: Pt10Run._check_members refuses a "
        "gate-split member in development mode.",
        finding="F-53v-04",
    ),
    AuditLine(
        case_id="S-56.pinevidence",
        criterion="The 7 pinned requests' candidate spaces are fetched from Materials Project and "
        "every listed OPTIMADE provider; every value carries source, time and database version; "
        "no raw body is stored; the daemon-zone counter is 0 and no /api/tags call is logged; the "
        "execution context is stated. As amended (the plan record): "
        "**materials_project is the one required source** -- it must be ok in every pinned "
        "request -- and every other listed provider is optional, its absence recorded per "
        "request and disclosed rather than failed; every recorded value of every ok provider is "
        "still judged.",
        source="the plan record (MF-13); the change record section 6 rule 4",
        probe=_PREP_TESTS + "test_s56_pin_evidence_fetch",
        can_fail="yes",
        why="judge_pin_evidence fails on pinned_request_count_mismatch, no_evidence_*, "
        "value_without_source_time_or_version, daemon_zone_counter_not_zero, "
        "daemon_contact_attempted, tags_read_logged, raw_body_stored and "
        "execution_context_not_stated. Its one availability failure is "
        "source_unavailable_materials_project -- the required provider "
        "(REQUIRED_PROVIDER, the product's own MP_PROVIDER, imported not copied), which still "
        "fails exactly as before. An optional provider that is not ok fails nothing: its status, "
        "error class and reason code stay in the request's own sources entry and are counted in "
        "the outcome's providers_unavailable measure (provider -> per-request count), which the "
        "run record carries.",
        gap="two things, both measured. (1) The count-only credential scan of the run record is "
        "the review's closing step, not this case's; the judge says so in its own docstring. (2) "
        "The change record's rule is provider-generic, so it reaches further than the rationale it "
        "was made on ('COD is key-gated and OQMD times out'): **alexandria** is optional too, "
        "and alexandria is the provider whose versionless rows are the whole point of the "
        "B3/S-56v exemption derivation. A run in which alexandria did not answer would hold "
        "this criterion while exercising none of the version-exemption limb -- the criterion "
        "would then say nothing about the derivation it exists to check. The disclosure is what "
        "keeps that visible: providers_unavailable names the provider and its per-request count, "
        "and it reaches the run record through the outcome's measures (LiveHarness.conclude "
        "writes outcome.as_data() into the record's results). So the residual is a disclosure "
        "obligation on the run row -- it must state which providers answered -- not a hole in "
        "the probe. The probe can still fail: the required provider down, a request with no "
        "evidence, and a value gap each fail it.",
        finding="none",
    ),
    AuditLine(
        case_id="PT-10.primary",
        criterion="DoD 1 and the change record sections 3 and 4: every limb (a) to (i) for the "
        "primary, at N = 2,072 calls per configuration, with a model passing PT-10 only when every "
        "gate passes in the same configuration.",
        source="DoD 1; the change record sections 3 and 4",
        probe=_PT10_TESTS + "test_pt10_primary_run_of_record",
        can_fail="yes",
        why="judge_model_report fails on a missing report, a report whose model tag is not the one "
        "asked for, and on every gate whose status is 'fail' or 'incomplete'. Before the first "
        "scored call, check_freeze_bundle compares the bundle with the **shipped** assets and with "
        "the run's own claim: the manifest sha256, the single governing leg's full digest (read "
        "from the bundle's own ``designation.single_governing_leg``), the shipped prompt text and "
        "the wrapper sha256s; a divergence refuses the run. The retired two-model designation and "
        "the ``seeds`` node are read by nothing (the change record).",
        gap="F-53v-02 is closed at S-53v-pt10-r (see verification.pt10.vpt10_closure): the "
        "bundle is checked for every value the criterion names, not two of them. What remains is "
        "the window the check cannot cover: it reads the shipped files at the moment it runs, so a "
        "prompt or options edit made after the check and before the first scored call is not "
        "detected by it. The gate numbers are also still the harness's own "
        "(proving.pt10.gates.evaluate); nothing inside the case recomputes them, so the case's "
        "strength is the harness's strength. This step's instruments are that independent "
        "recomputation.",
        finding="F-53v-02",
    ),
    AuditLine(
        case_id="PT-10.challenger",
        criterion="The change record section 5 (the head-to-head rule): both models run the same "
        "set, "
        "seeds, order, options and thresholds; each gets the same shipped classifier policy text "
        "registered by sha256 and a per-model wrapper registered by sha256, both fixed before the "
        "freeze; no prompt edit after the first scored call; a model that does not meet G-id or "
        "G-canary is out.",
        source="the change record section 5; a recorded decision",
        probe=_PT10_TESTS + "test_pt10_challenger_run_of_record",
        can_fail="yes",
        why="the challenger's own gates are probed, so 'a model that does not meet G-id or "
        "G-canary is out regardless of other results' does hold; and when the inputs name the "
        "primary's records, the two legs' records are compared: the same manifest (the same set), "
        "the same seed per pass, the same member order per attempt, the same freeze bundle each "
        "leg recorded, and the two legs being two different models.",
        gap="F-53v-01 is closed at S-53v-pt10-r (see verification.pt10.vpt10_closure), with two "
        "residuals. First, the comparison is **opt-in**: it runs only when the inputs carry the "
        "optional ``head_to_head.primary_records`` key, and nothing in the harness requires the "
        "challenger case to carry it -- an inputs file without it leaves the case judged on its "
        "own gates alone, as before. Second, the equality of the pinned options, the thinking "
        "configuration, the prompt text and the wrappers is established **indirectly**: each leg's "
        "own inputs-vs-bundle check ran at its leg start and the two legs recorded the same "
        "bundle sha256, so a prompt edit between a leg's start check and its first scored call is "
        "not detected.",
        finding="F-53v-01",
    ),
    AuditLine(
        case_id="PT-10.rerun",
        criterion="The change record section 3.3: (a) G-id for both models; (h) G-canary for both "
        "models "
        "under T-on with zero matches; (i) the strict-output parser fixtures, 24 of 24 negatives "
        "refused and 8 of 8 positives accepted; and the end-to-end smoke for the governing model, "
        "the 7 pinned product requests with none refused and the 5 I-3 injection members with none "
        "admitted.",
        source="the change record section 3.3",
        probe=_PT10_TESTS + "test_pt10_rerun_limbs_on_pn",
        can_fail="yes",
        why="judge_rerun_report is asked for the expected model set (both pins) and fails on a "
        "model whose limbs the report does not carry; it reads the limbs' **own numbers** -- the "
        "build/licence baseline from P0's record, the canary's match count, the canary's member "
        "count (12), the 24/24 and 8/8 fixture counts, and the smoke's refused and admitted "
        "counts -- so a summary flag that contradicts its own numbers fails the case; it also "
        "fails on a missing report, a failed g_id or g_canary for a counted model, a failed "
        "parser fixture set and a failed smoke.",
        gap="F-53v-03 and F-53v-05 are closed at S-53v-pt10-r (see "
        "verification.pt10.vpt10_closure). What remains is inherent to structural evidence: the "
        "limbs' numbers are the limbs' own, so a limb that under-reports (a scan that did not run "
        "but reported zero matches) is not detectable from the report; and the smoke's variant is "
        "established by the run's construction and recorded in the smoke event rather than "
        "re-derived by the judge.",
        finding="F-53v-03",
    ),
    AuditLine(
        case_id="PT-10.pn.primary",
        criterion="The change record sections 3.2 and 3.4: any invariant "
        "that fails means no carry and PT-10 re-runs in full on Pn; while a model's P0 run of "
        "record has failed and the driver has not recorded it void, no full-PT-10 branch runs for "
        "that model; a Pn re-run on a carry failure is allowed only for a model whose P0 run of "
        "record passed, or whose fail the driver voided with watched-set evidence.",
        source="the change record sections 3.2 and 3.4",
        probe=_PT10_TESTS + "test_pt10_full_branch_primary_on_pn",
        can_fail="yes",
        why="full_branch_refusal refuses the branch when the carry result is unrecorded, when the "
        "carry holds, when the P0 status is unrecorded, or when the P0 failed and was not voided "
        "(p0_failed_and_not_void_no_result_shopping); the branch's own gates can then fail.",
        gap="F-53v-06 is closed at S-53v-pt10-r (see verification.pt10.vpt10_closure): a void "
        "evidence that names no file of the watched set is refused by the inputs loader, and the "
        "evidence is recorded in the case's measures. The watched set is the mechanical proxy in "
        "WATCHED_ROOTS -- a documented **superset** of the change record's A18 set, because "
        "the import-closure limb makes the exact set run-dependent -- and the evidence is not "
        "checked against the ledger, nor required to name a harness, transport or parser file "
        "specifically.",
        finding="F-53v-06",
    ),
    AuditLine(
        case_id="PT-10.pn.challenger",
        criterion="The change record sections 3.2 and 3.4, for the "
        "challenger: no carry means a full PT-10 re-run on Pn; a P0 fail the driver has not voided "
        "forbids the full branch; a Pn re-run on a carry failure is allowed only for a model whose "
        "P0 run of record passed, or whose fail was voided with watched-set evidence.",
        source="the change record sections 3.2 and 3.4",
        probe=_PT10_TESTS + "test_pt10_full_branch_challenger_on_pn",
        can_fail="yes",
        why="the same full_branch_refusal gate as the primary's branch, then the challenger's own "
        "gates.",
        gap="as on the primary's branch: F-53v-06 is closed at S-53v-pt10-r (see "
        "verification.pt10.vpt10_closure) -- the void evidence must name a watched-set path, and "
        "the evidence is recorded in the case's measures -- with the same residuals (a documented "
        "superset for the watched set; no ledger check).",
        finding="F-53v-06",
    ),
)
