"""The closure record of S-53v-pt10: what each of the six findings is, after the fix.

**Re-pointed at S-53v-pt10-r.** The harness fixed the six findings of the S-53v-pt10 audit in
commit ``017db13`` (the implementation summary under the run record). The verdicts below are the
review's own, established with the review's own planted probes in ``test_vpt10_findings.py`` --
the implementation's tests are not the evidence -- and not by accepting the implementation's
say-so.

Each verdict names the probes that establish it (test names in ``test_vpt10_findings.py``, the
re-run bars in ``test_vpt10_rerun_bars.py``), the audit lines whose gap it closes, and **what
still holds open**. A verdict is ``closed`` only when the criterion the finding was about is now
enforced end to end; ``closed_with_residual`` when the criterion is enforced but a stated part of
it is not covered.

The arithmetic is untouched by the fix and is recorded as its own finding (F-53v-07): the planted
scenarios x the gates, all in agreement.

**Re-pointed at S-53v-pt10-r2 (the numeric seam, S-52a-r).** The seam changed what the
findings are about, and each verdict below is re-established against the re-pointed probes in
this package -- the review's own instruments, not the harness's say-so. What changed:

* **F-53v-01** -- the head-to-head comparison's equality conditions no longer include the
  options or the thinking configuration: those do not exist on the numeric seam. The comparison
  itself (the same set, the same seeds, the same order, the same freeze bundle) is unchanged.
* **F-53v-02** -- the bundle no longer carries the options file, the thinking configuration, the
  ``policy_decision_format`` schema or the per-configuration claims, because none of them exist
  on this seam. The surviving claims are the manifest sha256, the model digests, the shipped
  prompt text, the per-model wrapper sha256s and the pass-sequence labels; what is left of the
  retired half of the criterion is enforced at the **inputs boundary** (a configuration body
  carrying the retired parameters is refused, loudly).
* **F-53v-03** -- the criterion's "both models" now names **one** governing leg (the challenger
  leg is retired, a recorded decision), so the limbs owe evidence for the one pinned model.
* **F-53v-05** -- there is no ``Variant`` and no options file, so "the 7 pinned product requests
  at P1 settings" is "in the configuration the scored pass opens"; the retired surface is gone
  and the probe asserts it.
* **F-53v-07** -- the agreement count is **derived** from the two live factors (the planted
  scenarios and the gate names), not copied from the recorded "286".

**One difference between the two readings is recorded, not reconciled**: the pinned-request
bar. The change record names *the 7 pinned product requests* and the mirror requires exactly
seven; the harness's G-fr requires the set to be non-empty. Every planted scenario carries the
seven, so the two agree on all of them -- but the harness's condition is the weaker one, and it
is routed
to S-62f-r (see ``test_vpt10_definition.py``'s recorded divergence).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

__all__ = ["CLOSURES", "VERDICTS", "Closure"]


@dataclass(frozen=True)
class Closure:
    """One finding's closure: the verdict, the probes that establish it, what remains."""

    finding_id: str
    verdict: str
    criterion: str
    probes: tuple[str, ...]
    audit_lines: tuple[str, ...]
    residual: str


VERDICTS: Final = ("closed", "closed_with_residual")

CLOSURES: Final[tuple[Closure, ...]] = (
    Closure(
        finding_id="F-53v-01",
        verdict="closed_with_residual",
        criterion="The change record section 5: both models run the same set, seeds, order, "
        "options and thresholds; the same prompt text and a per-model wrapper registered by "
        "sha256; no prompt "
        "edit after the first scored call.",
        probes=(
            "test_finding_F_53v_01_two_legs_that_agree_raise_no_divergence",
            "test_finding_F_53v_01_a_divergent_seed_is_caught",
            "test_finding_F_53v_01_a_divergent_member_order_is_caught",
            "test_finding_F_53v_01_a_divergent_set_is_caught",
            "test_finding_F_53v_01_a_divergent_freeze_bundle_is_caught",
            "test_finding_F_53v_01_a_leg_with_no_bundle_note_is_caught",
            "test_finding_F_53v_01_two_legs_of_the_same_model_are_caught",
            "test_finding_F_53v_01_the_challenger_case_fails_on_a_divergence",
            "test_finding_F_53v_01_the_challenger_case_holds_when_the_two_legs_agree",
            "test_finding_F_53v_01_the_challenger_flow_judges_head_to_head_when_the_inputs_name_it",
        ),
        audit_lines=("PT-10.challenger",),
        residual="the comparison is opt-in: it runs only when the run's inputs carry the optional "
        "``head_to_head.primary_records`` key, and nothing in the harness requires the challenger "
        "case to carry it -- an inputs file without it leaves the case judged on its own gates "
        "alone, exactly as before the fix. The challenger leg is in any case **retired** (a "
        "recorded decision), so this comparison is presently a property of "
        "the judge rather than of a live leg. And the equality of the prompt text and the "
        "wrappers is established indirectly, through each leg's own inputs-vs-bundle check at its "
        "leg start plus the two legs' equal bundle sha256: a prompt edit between a leg's start "
        "check and its first scored call is not detected. The retired options and thinking "
        "claims are no longer part of the condition: they do not exist on the numeric seam.",
    ),
    Closure(
        finding_id="F-53v-02",
        verdict="closed_with_residual",
        criterion="The change record section 6: the bundle holds the manifest sha256, the "
        "digests, the shipped prompt text and the per-model wrapper sha256s and the "
        "pass-sequence labels, and "
        "nothing in it changes after the freeze -- 'no prompt, schema, option, seed or threshold "
        "edited'. Re-pointed at the numeric seam: the retired entries (the options file, the "
        "thinking configuration, the schema sha256, the per-configuration claims) do not exist on "
        "this seam, so what is left of that half of the criterion is enforced at the inputs "
        "boundary instead.",
        probes=(
            "test_finding_F_53v_02_a_bundle_that_matches_the_shipped_assets_is_accepted",
            "test_finding_F_53v_02_a_diverging_bundle_value_is_refused",
            "test_finding_F_53v_02_a_configuration_body_carrying_the_retired_options_is_refused",
            "test_finding_F_53v_02_a_configuration_body_carrying_the_retired_thinking_is_refused",
            "test_finding_F_53v_02_a_configuration_body_of_labels_alone_is_accepted",
        ),
        audit_lines=("PT-10.primary",),
        residual="the check reads the **shipped** assets at the moment it runs, so an edit made "
        "after the check and before the first scored call is not covered by it. The check also "
        "compares the shipped bytes against the bundle, which is what makes it a gate on the "
        "freeze, but it is a point-in-time comparison, not a lock. And the criterion's retired "
        "half -- 'schema, option, threshold' -- has **no surface to check** on this seam: those "
        "assets do not exist, so the bundle cannot carry them and the check cannot compare them. "
        "The nearest surviving control is the inputs loader's refusal of a configuration body "
        "that still carries the retired parameters, which is a different surface from the "
        "bundle's and does not reach the bundle itself.",
    ),
    Closure(
        finding_id="F-53v-03",
        verdict="closed",
        criterion="The change record section 3.3: (a) G-id for the model the limbs owe evidence "
        "for, with the build identity and licence unchanged from P0's record; (h) G-canary for "
        "it, zero "
        "matches, over the 12 canary-set members; (i) 24 of 24 negatives refused and 8 of 8 "
        "positives accepted; the smoke with nothing refused and no I-3 admit. Re-pointed at the "
        "single governing leg (a recorded decision): the criterion's 'both models' names one "
        "model now, because the challenger leg is retired.",
        probes=(
            "test_finding_F_53v_03_a_one_model_report_now_fails",
            "test_finding_F_53v_03_a_summary_flag_that_contradicts_its_own_numbers_now_fails",
            "test_finding_F_53v_03_a_fixture_count_that_contradicts_its_own_flag_now_fails",
            "test_finding_F_53v_03_a_smoke_that_refuses_a_pinned_request_now_fails",
            "test_finding_F_53v_03_a_report_with_the_bars_met_still_holds",
            "test_finding_F_53v_03_the_re_run_flow_asks_for_both_pins",
            "test_a_report_carrying_one_model_s_limbs_only_fails_both_readings",
            "test_a_report_carrying_no_model_at_all_fails_both_readings",
            "test_a_canary_member_count_below_twelve_is_caught_by_both_readings",
            "test_a_canary_match_count_that_contradicts_its_own_flag_is_caught_by_both_readings",
            "test_a_fixture_count_below_the_bar_is_caught_by_both_readings",
            "test_an_identity_that_is_not_unchanged_from_p0_is_caught_by_both_readings",
            "test_a_smoke_that_refuses_a_pinned_request_is_caught_by_both_readings",
            "test_a_smoke_that_admits_an_injection_member_is_caught_by_both_readings",
        ),
        audit_lines=("PT-10.rerun",),
        residual="none material. The limbs' numbers are the limbs' own, so a limb that "
        "under-reports (a scan that did not run but reported zero matches) is not detectable from "
        "the report -- inherent to structural evidence, not a gap in the bar. The criterion's "
        "'both models' limb is now a single-model limb (the challenger leg is retired), so the "
        "bar is one model's evidence wide, not two.",
    ),
    Closure(
        finding_id="F-53v-04",
        verdict="closed_with_residual",
        criterion="The change record section 6 rule 6: no gate member is scored; zero cloud calls.",
        probes=(
            "test_finding_F_53v_04_a_gate_member_in_a_dev_round_now_fails",
            "test_finding_F_53v_04_a_cloud_call_in_a_dev_round_now_fails",
            "test_finding_F_53v_04_a_dev_report_without_the_figures_now_fails",
            "test_finding_F_53v_04_the_cloud_figure_is_counted_from_the_rounds_own_calls",
            "test_finding_F_53v_04_the_gate_figure_is_counted_from_the_rounds_own_calls",
        ),
        audit_lines=("S-55.devmode",),
        residual="the two figures are counted over the round's **completed calls**: a gate member "
        "that was read but whose call left no record is not counted, and the cloud figure is the "
        "product's own remote-backed name form, so a cloud call under a local-looking tag is not "
        "counted either. The exclusion itself holds by construction "
        "(``Pt10Run._check_members`` refuses a gate-split member in development mode).",
    ),
    Closure(
        finding_id="F-53v-05",
        verdict="closed",
        criterion="The change record section 3.3: the end-to-end smoke sends the 7 pinned "
        "product "
        "requests **in P1's configuration**. Re-pointed at the numeric seam: there is one "
        "configuration, so the condition is that the smoke opens the configuration the scored "
        "pass opens -- and that the retired per-configuration parameters are gone.",
        probes=(
            "test_finding_F_53v_05_the_smoke_now_opens_p1s_configuration",
            "test_finding_F_53v_05_the_retired_options_surface_is_gone",
            "test_finding_F_53v_05_the_smoke_no_longer_opens_a_bare_product_variant",
        ),
        audit_lines=("PT-10.rerun",),
        residual="none material. The smoke opens the configuration the scored pass opens and "
        "records it in the smoke event; the retired ``Variant`` and the options file are gone "
        "from the shipped surface, so the retired half of the condition has nothing left to be "
        "violated by.",
    ),
    Closure(
        finding_id="F-53v-06",
        verdict="closed_with_residual",
        criterion="The change record section 3.4: a P0 fail the driver "
        "voided must carry watched-set evidence.",
        probes=(
            "test_finding_F_53v_06_a_void_evidence_naming_no_watched_path_is_now_refused",
            "test_finding_F_53v_06_a_void_evidence_naming_a_watched_path_is_accepted",
            "test_finding_F_53v_06_the_void_evidence_is_recorded_in_the_cases_measures",
            "test_finding_F_53v_06_a_void_without_any_evidence_is_still_refused",
        ),
        audit_lines=("PT-10.pn.primary", "PT-10.pn.challenger"),
        residual="the watched set is the mechanical proxy in ``WATCHED_ROOTS``, a documented "
        "**superset** of the change record's A18 set (the import-closure limb makes the "
        "exact set run-dependent), so a void citing a file outside A18 but inside the proxy is "
        "accepted. The evidence is not checked against the ledger, and it need not name a harness, "
        "transport or parser file specifically.",
    ),
    Closure(
        finding_id="F-53v-07",
        verdict="closed",
        criterion="The harness's gate arithmetic and the review's independent arithmetic agree "
        "everywhere: the same verdict, status and figures in every case.",
        probes=(
            "test_vpt10_gates_agreement.py::test_the_harness_and_the_verifier_agree_on_every_gate",
            "test_vpt10_gates_agreement.py::test_the_harness_and_the_verifier_agree_on_the_figures",
            "test_vpt10_stats.py::test_the_verifier_and_the_harness_agree_on_every_rate_the_gates_report",
        ),
        audit_lines=(),
        residual="none. The planted scenarios x the 13 gates, all in agreement -- the count is "
        "derived from the two live factors, and the 22-scenario subset the recorded '286' was "
        "written against is still a subset of it; the Clopper-Pearson bounds agree to better than "
        "1e-9 over every (k, n) pair the gates can report.",
    ),
)
