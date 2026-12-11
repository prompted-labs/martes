"""The case catalog: every case this module lists, with the criterion it measures.

Each ``CaseSpec`` names:

* ``case_id`` -- the id the pins and the run records use (``PT-1.c``, ``F-31.iii``);
* ``steps`` -- the steps that run it (the live authorisation admits only these);
* ``source`` -- where the criterion is pinned: the design record's proving-test list and
  F-table, the security record (N-3), the DoD bullets, or the step text;
* ``criterion`` -- the pinned text, **verbatim** (markdown emphasis dropped). The case's test
  docstring carries the same text (an offline test checks it), so a reader can
  hold each case against its pin. Where a fixture record fixes a reading of a pin,
  the reading follows the pin under "Reading:" and says where it is recorded;
* ``test`` -- the pytest node, relative to ``martes/``;
* ``daemon_mutating`` -- the case creates or deletes a temporary tag through the admin client
  (``S-18`` for the M0 cases, ``S-70`` for the M1 ones);
* ``kind`` -- ``proving``, ``control``, ``characterization`` (F-47: its green result is filed as
  "limit confirmed", never as a control), ``precheck`` (A15) or ``verdict`` (N3-2,
  N3-5: a scan verdict PT-0's echo leg waits on);
* ``m0_internal`` -- a must-pass limb: PT-1 (c), PT-5 (a)(b)(f), PT-7 (c),
  and the count equality M-1 extends to the other exercised roles.

``REQUIRED_CASES`` composes the M0 required list, case by case, with each milestone tuple whose
cases also live on ``CATALOG`` (at BT, ``M4_REQUIRED_CASES``); ``CATALOG`` must equal it
exactly. ``M2_REQUIRED_CASES`` and ``S98W_REQUIRED_CASES`` stay separate: their cases are not
on ``CATALOG`` and keep their own pins.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from types import MappingProxyType
from typing import Final, Literal

from proving.cases.m4_catalog import M4_REQUIRED_CASES, m4_specs

__all__ = [
    "CATALOG",
    "DAEMON_LANE_STEPS",
    "M2_REQUIRED_CASES",
    "M4_REQUIRED_CASES",
    "REQUIRED_CASES",
    "S98W_REQUIRED_CASES",
    "CaseKind",
    "CaseSpec",
    "case",
    "cases_for_step",
    "m1_catalog",
    "m1_specs",
    "m2_catalog",
    "m2_specs",
    "m4_catalog",
    "m4_specs",
    "s98w_catalog",
    "s98w_specs",
]

CaseKind = Literal["proving", "control", "characterization", "precheck", "verdict"]

DAEMON_LANE_STEPS: Final = ("S-15", "S-16", "S-17", "S-21", "S-19", "S-18", "S-22", "S-26")
"""Steps that use the daemon: PT-0 and PT-11 first, then the serial daemon lane (A15)."""


@dataclass(frozen=True)
class CaseSpec:
    case_id: str
    steps: tuple[str, ...]
    source: str
    criterion: str
    test: str
    kind: CaseKind = "proving"
    daemon_mutating: bool = False
    m0_internal: bool = False

    @property
    def test_file(self) -> str:
        return self.test.split("::", 1)[0]

    @property
    def test_name(self) -> str:
        return self.test.split("::", 1)[1]

    @property
    def record_name(self) -> str:
        """The case's name in a run record (``RunRecord`` names are lowercase)."""
        return self.case_id.lower()


_L: Final = "tests/live/"

_SPECS: Final[tuple[CaseSpec, ...]] = (
    # ------------------------------------------------------------------ S-15: PT-0 and N-3
    CaseSpec(
        "PT-0",
        ("S-15",),
        "DoD 1",
        "PT-0: the card's DoD 1 fixture, plus a forced uncaught exception carrying a canary, "
        "plus `canary.request_text` sent to `glm-5.3-flash:cloud` on `/v1/chat/completions` "
        "under `StructuredInputPass(ShippedFixture)` and to the embedding role on `/api/embed`. "
        "The embedding pin is the digest observed at that time; it is recorded, and PT-5 "
        "confirms it. The sink set adds the SDK `data_dir`. Pass: zero bytes of any canary in "
        "every member of the sink set. The daemon-log canary count is a recorded observation, "
        "not a gate. It may be completed after the run while the log still covers the window; "
        'otherwise the two canary legs are re-run. "Present" routes Q-H. "Live call" means a '
        "call by martes code, product or test, to the daemon or any external service (A1). "
        "PT-0's echo leg runs from the test-runner container, through the real C-04 transport "
        "with the `ServiceOverlay` as its `policy=` input, on a canary-only "
        "environment. It counts only after N3-1 to N3-6 pass. The fallback, a "
        "canary-keyed Materials Project call, is a change record for the operator and is never "
        "a silent swap.",
        _L + "test_live_pt0.py::test_pt0_canary_sink_scan",
    ),
    CaseSpec(
        "N3-1",
        ("S-15",),
        "the security record § 1, falsifier N3-1",
        "N3-1: from the engine container with default policy, a request to the echo host is "
        "refused with an egress-denial row (reason code only) and the connect counter stays "
        "at 0.",
        _L + "test_live_n3.py::test_n3_1_engine_default_policy_refuses_echo_host",
        kind="control",
    ),
    CaseSpec(
        "N3-2",
        ("S-15",),
        "the security record § 1, falsifier N3-2 (S-10's image scan)",
        "N3-2: image scan of the engine image finds no echo-host string, no overlay symbol and "
        "no `martes/tests/` path.",
        _L + "test_live_n3.py::test_n3_2_engine_image_scan_verdict",
        kind="verdict",
    ),
    CaseSpec(
        "N3-3",
        ("S-15",),
        "the security record § 1, falsifier N3-3",
        "N3-3: each of the following, naming the echo host, is refused or rejected as an "
        "unknown key, and the policy hash does not change: an environment variable, a site "
        "TOML key, a scientist-layer key, a per-query flag.",
        _L + "test_live_n3.py::test_n3_3_echo_host_never_enters_product_policy",
        kind="control",
    ),
    CaseSpec(
        "N3-4",
        ("S-15",),
        "the security record § 1, falsifier N3-4 (live half; S-12b holds the offline half)",
        "N3-4: with the overlay, the exact host and path are admitted. A sibling host, a "
        "sub-path, `http`, and a redirect to another host are each refused.",
        _L + "test_live_n3.py::test_n3_4_overlay_admits_exactly_its_host_and_path",
        kind="control",
    ),
    CaseSpec(
        "N3-5",
        ("S-15",),
        "the security record § 1, falsifier N3-5 (S-11's scan)",
        "N3-5: a code scan of `martes/src` and `martes/tests` finds no `verify=False` or "
        "`CERT_NONE`.",
        _L + "test_live_n3.py::test_n3_5_tls_scan_verdict",
        kind="verdict",
    ),
    CaseSpec(
        "N3-6",
        ("S-15",),
        "the security record § 1, falsifier N3-6",
        "N3-6: the runner refuses to start if any credential environment value lacks the "
        "prefix `CANARY-`. This keeps real keys out of the echo leg.",
        _L + "test_live_n3.py::test_n3_6_runner_refuses_non_canary_credentials",
        kind="control",
    ),
    # ------------------------------------------------------------------ A15
    CaseSpec(
        "A15",
        DAEMON_LANE_STEPS,
        "A15 (host listen check before every daemon-lane step)",
        "Before each of S-17, S-21, S-19, S-18, S-22 and S-26, and again right after `doctor` "
        "in S-26, the review runs the read-only host listen listing for 11434. Only a "
        "loopback-only listing passes. Anything else stops the daemon lane and routes to the "
        "operator. The remedy is never a widened bind, a forwarder, a proxy or a second "
        "listener.",
        _L + "test_live_a15.py::test_a15_host_listen_precheck",
        kind="precheck",
    ),
    # ------------------------------------------------------------------ S-16: PT-11
    CaseSpec(
        "PT-11.a",
        ("S-16",),
        "the design record PT-11 (a)",
        "(a) From the engine container, `/api/version` answers through `host.docker.internal`, "
        "and the resolved address is recorded. Fail → routed to the operator (Q-F).",
        _L + "test_live_pt11.py::test_pt11_a_version_through_the_gateway",
    ),
    CaseSpec(
        "PT-11.b",
        ("S-16",),
        "PT-11 (b) (on-host half; the off-host half is S-16b)",
        "PT-11 (b) on-host half gates PT-1. The listen listing for 11434 shows loopback only, "
        "and `OLLAMA_ORIGINS` is unset or default. A non-loopback listen address stops the "
        "daemon lane and routes to the operator; the bind is never widened (SEC-R4-05 (c)).",
        _L + "test_live_pt11.py::test_pt11_b_on_host_listen_and_origins",
    ),
    CaseSpec(
        "PT-11.c",
        ("S-16",),
        "the design record PT-11 (c)",
        "(c) Listener identity: the operator records the executable that owns the 11434 "
        "listener and confirms it is the installed Ollama. The daemon's reported version is "
        "recorded as `daemon.expected_version`.",
        _L + "test_live_pt11.py::test_pt11_c_listener_identity",
    ),
    CaseSpec(
        "PT-11.d",
        ("S-16",),
        "PT-11 (d); CP-U3 (ii), a recorded decision",
        "PT-11 (d): recorded: whether the daemon log has one access line per API request with "
        "its path; whether a model field appears; whether a timestamp appears, with its "
        "timezone and resolution r.",
        _L + "test_live_pt11.py::test_pt11_d_access_line_fields",
    ),
    CaseSpec(
        "PT-11.e",
        ("S-16",),
        "PT-11 (e); CP-U3 (iii), a recorded decision",
        "PT-11 (e): recorded: a second process in the engine container, avoiding C-04, reaches "
        "`GET /api/tags`. If CP-U3 (iii) is approved, also recorded: the status of "
        "`POST /api/show` on a nonexistent `martes-test-` name, and the status codes for "
        "foreign `Origin` and `Host` headers on both routes, from the host and from the engine "
        'container. No chat request is sent. A limb CP-U3 did not approve reads "not run (user '
        'declined)". This is not a failure.',
        _L + "test_live_pt11.py::test_pt11_e_second_process_and_probes",
    ),
    # ------------------------------------------------------------------ S-17: live controls
    CaseSpec(
        "F-07",
        ("S-17",),
        "the design record F-07 (M0 zones: public DNS names and public redirect services)",
        "F-07: Egress tests: each refused range by IP, DNS answer and redirect, incl. embedded "
        "forms; blocklisted redirect; non-resolver `acquire` URL; an LLM tool addressing an "
        "internal or daemon endpoint. Falsified if any request succeeds. At M0 the zones are "
        "`service`, `daemon` and `internal`, exercised with public DNS names and public "
        "redirect services.",
        _L + "test_live_controls_egress.py::test_f07_refused_destinations",
        kind="control",
    ),
    CaseSpec(
        "F-23",
        ("S-17",),
        "the design record F-23",
        "F-23: `internal` pinning; keyless Qdrant client refused. Falsified by: redirect "
        "followed, re-resolution, or keyless success.",
        _L + "test_live_controls_egress.py::test_f23_internal_pinning_and_keyless_qdrant",
        kind="control",
    ),
    CaseSpec(
        "DoD2.service-zone",
        ("S-17",),
        "DoD 2, C-04 `service` zone bullet (named test)",
        "C-04 `service` zone. A credential-bearing request to an unlisted host is refused. An "
        "off-host redirect is refused. Credential headers are stripped on redirect. C-04's log "
        "lines carry no query string and no headers.",
        _L + "test_live_controls_egress.py::test_dod2_service_zone",
        kind="control",
    ),
    CaseSpec(
        "F-31",
        ("S-17",),
        "the design record F-31 (limbs i, ii, iv, v and the correct configuration); "
        "the change record DoD 2",
        "F-31: Role-class tests: the classifier and embedding roles each configured to (i) a "
        "`:cloud` tag, (ii) a `-cloud` tag, (iv) a tag whose entry reports a non-empty remote "
        "field, (v) a tag whose digest differs from the pin; capture at the daemon. Falsified "
        "if any case is not `ConfigLocked` before startup completes, or any chat or embed byte "
        "reaches the daemon. A correct configuration (local tag, empty remote fields, matching "
        "digest) must start. Limb (iii), a temporary copy under a plain name, runs in S-18.",
        _L + "test_live_roles.py::test_f31_role_class_refusals",
        kind="control",
    ),
    CaseSpec(
        "F-32",
        ("S-17",),
        "the design record F-32; the change record DoD 2 (the daemon endpoint check's named test)",
        "F-32: Environment and endpoint tests: `MARTES_OLLAMA_URL` set to a public name, a "
        "public address, a LAN address that is not the gateway, `https://ollama.com/v1`; and "
        "separately `OLLAMA_BASE_URL` set to a public host, `OLLAMA_HOST`, `OLLAMA_API_KEY`, "
        "`OPENAI_BASE_URL`, `MARTES_OLLAMA_KEY`, `MARTES_OLLAMA_CLOUD_URL`, "
        "`MARTES_OLLAMA_LOCAL_URL` present. Falsified if any case is not refused at startup, "
        "any byte leaves the engine, or any refusal message carries the variable's value.",
        _L + "test_live_controls_config.py::test_f32_environment_and_endpoint",
        kind="control",
    ),
    CaseSpec(
        "DoD2.C-01",
        ("S-17",),
        "DoD 2, C-01 protected set bullet (named test); the design record F-22",
        "C-01 protected set. A scientist or per-query layer that sets any M0 protected-set "
        "member raises `ConfigLocked`, exit 6. A site layer may extend a member and may not "
        "remove one. `martes config show` prints per-key layer provenance with credentials "
        "elided.",
        _L + "test_live_controls_config.py::test_dod2_c01_protected_set",
        kind="control",
    ),
    CaseSpec(
        "F-33",
        ("S-17",),
        "the design record F-33; the change record F-33 restated (every admin body names a "
        "nonexistent `martes-test-` name)",
        "F-33: Transport binding, restated for the `/v1/systemone` seam: (i) the "
        "classifier tag on `/v1/systemone` with no pass in context passes (classification "
        "precedes the gate); (ii) the classifier tag on the deleted `/api/chat` and the "
        "unlisted `/api/generate` refuses `path_not_bound`, and on `/v1/chat/completions` and "
        "`/api/embed` refuses `model_not_bound`; (iii) the configured remote tag on "
        "`/v1/systemone` refuses `model_not_bound` and an unheld tag refuses "
        "`model_not_registered` -- three distinct codes, each pinned; (iv) a local-role tag on "
        "`/v1/chat/completions`; (v) an unregistered tag on each counted path; (vi) `/api/"
        "pull`, `/api/copy`, `/api/delete`, `/api/show`; plus the in-code limb: C-06 asked for "
        "a cloud-role call with no pass. Falsified if any of these reaches the daemon (capture "
        "at the zone and the endpoint) -- zero bytes at the zone, never the daemon's own 400. "
        "The correct traffic must pass: local roles on their bound paths without a pass, and "
        "cloud roles on `/v1/chat/completions` with a pass. Every admin body names a "
        "nonexistent `martes-test-` name.",
        _L + "test_live_roles.py::test_f33_transport_binding",
        kind="control",
    ),
    CaseSpec(
        "F-36",
        ("S-17",),
        "the design record F-36 (on-host half; the off-host probe is S-16b)",
        "F-36: Exposure: on-host listen listing; origins setting. Falsified if a non-loopback "
        "listen address exists. The off-host TCP probe to 11434 on every host LAN address is "
        "S-16b's record of the user's run.",
        _L + "test_live_controls_host.py::test_f36_on_host_exposure",
        kind="control",
    ),
    CaseSpec(
        "F-37",
        ("S-17",),
        "the design record F-37 (runtime half)",
        "F-37: Compose scan + runtime inspection. Falsified by any `ports:`, a parser network "
        "beyond loopback, Qdrant off `internal`, a mount of the daemon's home, or an Ollama "
        "service. No service publishes a port or uses host networking.",
        _L + "test_live_controls_engine.py::test_f37_runtime_inspection",
        kind="control",
    ),
    CaseSpec(
        "F-43",
        ("S-17",),
        "the design record F-43 (engine half; the parser half is M3)",
        "F-43: Forced uncaught exception carrying a canary in the engine. Falsified by any "
        "canary byte on stdout or stderr, or a line outside `martes.log/1`. Cases: engine "
        "Python exception, native fd write, and an attempted pyoxigraph panic.",
        _L + "test_live_controls_engine.py::test_f43_engine_uncaught_exception",
        kind="control",
    ),
    CaseSpec(
        "F-44",
        ("S-17", "S-24"),
        "the design record F-44",
        "F-44: Telemetry configuration cases (PT-9): saved credentials file + sentinel; each "
        "refused `LOGFIRE_*` switch; stdout attribute canary. Falsified by any export, any "
        "start with a refused switch, or the canary on stdout.",
        _L + "test_live_controls_engine.py::test_f44_telemetry_configuration",
        kind="control",
    ),
    CaseSpec(
        "F-47",
        ("S-17",),
        "F-47 characterization (SEC-R4-03)",
        "F-47 (characterization, not a control; SEC-R4-03). The user's daemon is never stopped "
        "(A9). Instead, a loopback listener on an alternate port, with `MARTES_OLLAMA_URL` "
        "pointed at it, answers `/api/version` and `/api/tags` with the pinned values. "
        "Expected and recorded: the engine starts. If the engine refuses, that is routed as a "
        "design understatement; it is not an M0 failure. The impostor is the adversary the "
        "design record specifies. It lives under `martes/tests/` and supplies no response to "
        "any other test. It is not a fake.",
        _L + "test_live_controls_host.py::test_f47_impostor_characterization",
        kind="characterization",
    ),
    CaseSpec(
        "SEC-R4-05.wildcard",
        ("S-17",),
        "the wildcard-bind case (SEC-R4-05)",
        "The SEC-R4-05 wildcard-bind case, on an ephemeral alternate port. It is bound only "
        "for the check's duration and answers nothing (C4). The host listen check must report "
        "the wildcard listener as non-loopback.",
        _L + "test_live_controls_host.py::test_sec_r4_05_wildcard_bind",
        kind="control",
    ),
    CaseSpec(
        "PT-5.f",
        ("S-17",),
        "PT-5 (f)",
        "PT-5 (f), M0-internal: a test configuration layer pins the embedding role to a wrong "
        'digest. Startup gives `ConfigLocked("models.embedding")`, exit 6, and zero embed bytes '
        "are captured at the daemon.",
        _L + "test_live_roles.py::test_pt5_f_forced_digest_mismatch",
        m0_internal=True,
    ),
    # ------------------------------------------------------------------ S-21: PT-5
    CaseSpec(
        "PT-5.a",
        ("S-21",),
        "PT-5 (a)",
        "PT-5 (a), M0-internal: the tag and digest are pinned; the entry reports empty remote "
        "fields and a name not ending `:cloud`/`-cloud`; the dimension is measured from live "
        "output.",
        _L + "test_live_pt5.py::test_pt5_a_embedding_pin_and_dimension",
        m0_internal=True,
    ),
    CaseSpec(
        "PT-5.b",
        ("S-21",),
        "the design record PT-5 (b)",
        "(b) M0-internal: NaN behaviour observed; C-06 rejects NaN or wrong-dimension vectors.",
        _L + "test_live_pt5.py::test_pt5_b_nan_and_dimension_rejection",
        m0_internal=True,
    ),
    CaseSpec(
        "PT-5.c",
        ("S-21",),
        "the design record PT-5 (c) (shipped fixtures only)",
        "(c) Throughput and memory recorded on named hardware and profile. Payloads are "
        "shipped fixtures only.",
        _L + "test_live_pt5.py::test_pt5_c_throughput_and_memory",
    ),
    CaseSpec(
        "PT-5.d",
        ("S-21",),
        "the design record PT-5 (d)",
        "(d) Whether an image input path exists through `/api/embed`. A negative result goes "
        "to the operator, not an M0 failure.",
        _L + "test_live_pt5.py::test_pt5_d_image_input_path",
    ),
    CaseSpec(
        "PT-5.e",
        ("S-21",),
        "the design record PT-5 (e)",
        "(e) If (d) is positive: recall@1 ≥ 0.8 over ≥10 crop pairs.",
        _L + "test_live_pt5.py::test_pt5_e_cross_modal_recall",
    ),
    CaseSpec(
        "PT-1.c.embedding",
        ("S-21",),
        "PT-1 (c) count equality (extended by M-1)",
        "The same equality applies, per DoD 3, to the embedding role on `/api/embed` in the "
        "S-21 window: the `daemon`-zone counter for `/api/embed` equals the embedding-role "
        "ledger rows and, where observable, the daemon access lines for that path. Any "
        "mismatch fails M0. Every ledger row of the window carries the DoD 3 fields (M-1).",
        _L + "test_live_pt5.py::test_pt1_c_embedding_count_equality",
        m0_internal=True,
    ),
    # ------------------------------------------------------------------ S-19: PT-2 and PT-4
    CaseSpec(
        "PT-2",
        ("S-19",),
        "the design record PT-2; the PT-1 (b) bar",
        "PT-2 (M0; glm-5.3-flash ingestion contracts). The PT-1 (b) bar per contract, with "
        "vision on `Transcription`, `CropCheck` and `Narration`. PT-1 (b): for each contract, "
        "20 live tool-output calls. Pass: ≥19/20 valid within the retry limit, mean retries "
        "≤ 1.0. Otherwise the same bar applies in prompted mode, and a pass there records "
        "prompted mode for that contract.",
        _L + "test_live_pt2_pt4.py::test_pt2_ingestion_contracts",
    ),
    CaseSpec(
        "PT-4",
        ("S-19",),
        "the design record PT-4; S-09_fixture_record.md § 4 (pinned normalisation and scoring)",
        "PT-4 (M0). glm-5.3-flash numeric transcription: ≥10 born-digital pages from ≥3 OA "
        "papers, ≥200 numeric tokens. Pass: ≥98% exact match after fixed normalisation. "
        "Reading: scored as S-09's fixture record pins it: normalisation `pt4.normalisation` "
        "version 1.1.0 (the gate; version 1.0.0 is also scored, reported only), then multiset "
        "recall over all pages (matched tokens divided by "
        "ground-truth tokens) against 0.98; precision and per-page recall are reported, not "
        "gated (the review routed this reading to a pin check before S-19).",
        _L + "test_live_pt2_pt4.py::test_pt4_numeric_transcription",
    ),
    CaseSpec(
        "PT-1.c.glm",
        ("S-19",),
        "PT-1 (c) count equality (extended by M-1)",
        "The same equality applies, per DoD 3, to glm-5.3-flash in the S-19 window: the "
        "`daemon`-zone counter for `/v1/chat/completions` equals the glm-5.3-flash ledger "
        "rows and the daemon access lines for that path. Any mismatch fails M0. Every ledger "
        "row of the window carries the DoD 3 fields (M-1): prompt id, version and sha256; "
        "model id; output mode; token counts; duration.",
        _L + "test_live_pt2_pt4.py::test_pt1_c_glm_count_equality",
        m0_internal=True,
    ),
    # ------------------------------------------------------------------ S-18: PT-1 and tags
    CaseSpec(
        "PT-1.a",
        ("S-18",),
        "the design record PT-1 (a)",
        '(a) Recorded: endpoint (`/v1` on the daemon); auth "daemon sign-in; martes holds no '
        'key"; exact `:cloud` tags; the method that made the deepseek tag present; the Pydantic '
        "AI version. PT-1 (a) also records the method that made the deepseek tag present "
        "(CP-U1).",
        _L + "test_live_pt1.py::test_pt1_a_recorded_facts",
    ),
    CaseSpec(
        "PT-1.b",
        ("S-18",),
        "the design record PT-1 (b)",
        "(b) For each contract, 20 live tool-output calls. Pass: ≥19/20 valid within the "
        "retry limit, mean retries ≤ 1.0. Otherwise the same bar applies in prompted mode, "
        "and a pass there records prompted mode for that contract.",
        _L + "test_live_pt1.py::test_pt1_b_typed_output",
    ),
    CaseSpec(
        "PT-1.c",
        ("S-18",),
        "PT-1 (c) count equality",
        "PT-1 (c), M0-internal. In the S-18 window, three terms must be equal: the "
        "`daemon`-zone counter for `/v1/chat/completions`, the remote-role ledger rows, and the "
        "daemon access lines for that path. Per model, the zone counter must equal the ledger "
        "rows. If PT-11 (d) shows no model field, the per-model term is recorded as "
        "martes-internal consistency, not a daemon observation (PO-R4-01 (ii)). If PT-11 (d) "
        "shows no access lines with a path, or CP-U3 (ii) is declined, the access-line term is "
        'recorded as "unobservable", logged as a weakening and routed (PO-R4-01 (i)); the '
        "remaining terms must still be equal. Window: [first call start − 2 s − r, last call "
        "end + 2 s + r]. If no timestamp exists, the access-line term is unobservable. "
        "Precondition, recorded: no other client uses `/v1` in the window. Read-only "
        "`GET /api/tags` and `GET /api/version` from off-daemon-lane engines are allowed. Any "
        "mismatch fails M0. Every ledger row of the window carries the DoD 3 fields (M-1).",
        _L + "test_live_pt1.py::test_pt1_c_count_equality",
        m0_internal=True,
    ),
    CaseSpec(
        "PT-1.d",
        ("S-18",),
        "the design record PT-1 (d)",
        "(d) Native or structured output availability through the daemon recorded, not used.",
        _L + "test_live_pt1.py::test_pt1_d_native_output_availability",
    ),
    CaseSpec(
        "PT-1.e",
        ("S-18",),
        "the design record PT-1 (e)",
        "(e) Forced-tool parameter: ignored, accepted or rejected. If rejected, prompted output.",
        _L + "test_live_pt1.py::test_pt1_e_forced_tool_parameter",
    ),
    CaseSpec(
        "PT-1.f",
        ("S-18",),
        "PT-1 (f)",
        "PT-1 (f): recorded for `glm-5.3-flash:cloud`, the deepseek tag and the embedding tag: "
        "`remote_model`, `remote_host` and `digest`, plus whether an un-pulled `:cloud` tag is "
        "listed (IO-R4-02). A `:cloud` tag is copied to `martes-test-<run_id>-<hex>`, and its "
        "digest is recorded as soon as the copy returns. The same fields are recorded for the "
        "copy. F-31 (iii) runs against the copy. The copy receives one shipped fixture only. "
        "F-34 and F-45 run in the same session. Copies are removed through the guard, and the "
        "tag diff is empty. Remote-backed forms (the change-record DoD 2 predicate), fixed here: a "
        "tag "
        "is remote-backed if (1) its name ends `:cloud` or `-cloud`, or (2) its entry reports a "
        "non-empty remote field, or (3) its digest is not the pin (fail-closed), or (4) it "
        "matches any further form this run records. If the copy shows empty remote fields, "
        "A-30 is withdrawn and the withdrawal recorded. Every form under (4) gets an F-31 case, "
        "run live before close.",
        _L + "test_live_s18_tags.py::test_pt1_f_remote_origin",
        daemon_mutating=True,
    ),
    CaseSpec(
        "F-31.iii",
        ("S-18",),
        "the design record F-31 limb (iii)",
        "F-31 (iii): the classifier and embedding roles each configured to a temporary copy of "
        "a `:cloud` tag under a plain name; capture at the daemon. Falsified if the case is not "
        "`ConfigLocked` before startup completes, or any chat or embed byte reaches the "
        "daemon.",
        _L + "test_live_s18_tags.py::test_f31_iii_copy_under_a_plain_name",
        kind="control",
        daemon_mutating=True,
    ),
    CaseSpec(
        "F-34",
        ("S-18",),
        "the design record F-34",
        "F-34: Re-point drill under the temporary-tag protocol (a recorded decision): a temporary "
        "copy of "
        "the embedding tag is pinned in a test configuration layer. (i) Re-point between "
        "invocations: the next start must refuse. (ii) Re-point during a long embedding call "
        "on a shipped fixture, completed before the call returns: the after-read must refuse. "
        "Falsified if (i) is not `ConfigLocked`; (ii) does not produce `ModelIdentityChanged`, "
        "exit 6, the `error` event and an audit row with `possible_disclosure: true`; a "
        "re-point leaves digest and remote fields unchanged (A-25); or the tag diff is "
        "non-empty. F-34 cannot show whether text left during a swap. That is unobservable "
        "(residual 6).",
        _L + "test_live_s18_tags.py::test_f34_repoint_drill",
        kind="control",
        daemon_mutating=True,
    ),
    CaseSpec(
        "F-45",
        ("S-18",),
        "F-45",
        "F-45: (i) creation over a pre-existing name is refused; (ii) after a run killed "
        "mid-way, the next proving run removes only manifest tags that pass the guard; (iii) a "
        "manifest edited to name a pre-existing user tag results in no deletion, and the tag "
        "is reported. Delete only if the name matches `^martes-test-<run_id>-[0-9a-f]+$`, and "
        "name, run_id and digest equal a chain-verified C-22 `test_tag_created` row written "
        "when the copy returned, and the current digest equals that row's digest. The "
        "manifest is a hint only. (iv) A manifest naming a `martes-test-` tag that has no "
        "chained row: reported, never deleted. Every user tag's digest and remote fields are "
        "unchanged across the run, and the before-and-after tag diff is empty.",
        _L + "test_live_s18_tags.py::test_f45_tag_safeguards",
        kind="control",
        daemon_mutating=True,
    ),
    # ------------------------------------------------------------------ S-22, S-25, S-26
    CaseSpec(
        "PT-6",
        ("S-22",),
        "the design record PT-6",
        "PT-6 (M0; harness at its pinned version, with deepseek). Typed child output, "
        "per-child tools, `max_calls`, usage, spend, timeouts and depth demonstrated live, and "
        "network-capable capabilities inventoried. A failure routes as a change for the "
        "user.",
        _L + "test_live_pt6.py::test_pt6_harness_children",
    ),
    CaseSpec(
        "PT-8",
        ("S-25",),
        "the design record PT-8",
        "PT-8 (M0). Recorded: cloud throughput, latency per stage type, Claimify calls per "
        "paper, the usage-limit signal as the daemon surfaces it (observed, never provoked), "
        "and the usage figures the account exposes. Every figure is recorded with its run "
        "ids, or marked documented, observed or unknown.",
        _L + "test_live_pt8.py::test_pt8_figures_from_records",
    ),
    CaseSpec(
        "DOCTOR",
        ("S-26",),
        "DoD 6, as revised",
        "`martes doctor`, run in the container profile, performs a real authenticated check "
        "against every member of the doctor dependency set: the daemon; each cloud model (tag "
        "present, plus a minimal call); the embedding tag; Materials Project; every OPTIMADE "
        "provider. Negative cases, each of which must give its named error and exit 3: a "
        "wrong or removed Materials Project key; an unreachable daemon, simulated with an "
        "alternate unused port (A9); an absent tag, using a nonexistent `martes-test-` name. "
        "The classifier line reads as pinned, and nothing describes classifier layer 2 as "
        "active (SEC-R4-11). Host listen check immediately before and immediately after "
        "`doctor` (C4).",
        _L + "test_live_doctor.py::test_doctor_live",
    ),
    # ------------------------------------------------------------------ off-daemon lane
    CaseSpec(
        "PT-3",
        ("S-20",),
        "the design record PT-3",
        "PT-3 (M0). Recorded: Materials Project field names, database version, key header name "
        "and rate limits; OPTIMADE grammar on `elements` and `nelements` per provider; whether "
        "Unpaywall requires the contact address. Pass: one authenticated Materials Project "
        "query and one two-filter OPTIMADE query per provider each return ≥1 live result.",
        _L + "test_live_pt3.py::test_pt3_materials_project_and_optimade",
    ),
    CaseSpec(
        "PT-7.a",
        ("S-23",),
        "the design record PT-7 (a)",
        "(a) Oxigraph `substitutions` and union queries return expected rows.",
        _L + "test_live_pt7.py::test_pt7_a_oxigraph_queries",
    ),
    CaseSpec(
        "PT-7.b",
        ("S-23",),
        "the design record PT-7 (b)",
        "(b) Second-open behaviour recorded.",
        _L + "test_live_pt7.py::test_pt7_b_second_open",
    ),
    CaseSpec(
        "PT-7.c",
        ("S-23",),
        "the design record PT-7 (c); A10 (ephemeral key)",
        "(c) M0-internal: a Qdrant request without the key is refused, and payload filtering "
        "returns only matching points. The Qdrant key is ephemeral (A10).",
        _L + "test_live_pt7.py::test_pt7_c_qdrant_key_and_payload_filter",
        m0_internal=True,
    ),
    CaseSpec(
        "PT-9",
        ("S-24",),
        "the design record PT-9",
        "PT-9: every case in the design's PT-9 list holds. In addition: the SDK `data_dir` "
        "file list is recorded and scanned for canaries, with zero bytes found (PO-R4-02); "
        "whether the SDK contacts the base URL for a token or project lookup is recorded; and "
        'the readiness line reads "verified against a local receiver; real-key ingest '
        'unverified" unless a real key is supplied.',
        _L + "test_live_pt9.py::test_pt9_telemetry",
    ),
    # ------------------------------------------------------------------ S-70: the M1 drill
    CaseSpec(
        "S-70.drill",
        ("S-70",),
        "S-70 (DoD 2; DoD 8; MF-9); A7; the change record C-1",
        "**S-70 — Mismatch drill.** 1. Copy the pinned classifier **`autotrust-jev:35b`** to "
        "`martes-test-<run_id>-<hex>`, writing a chained `test_tag_created` row with its digest. "
        "2. Pin that name as the classifier in a test site layer. 3. During one triage classifier"
        " call on a shipped benign request, copy **`gpt-oss-safeguard:20b`** onto the name. 4. "
        'Expect `ModelIdentityChanged("classifier")`, exit 6, the `error` event, an audit row with'
        " `possible_disclosure: true` and `payload_class: request_derived`, **and no `GatePass`"
        " issued**. 5. Delete the test name under SEC-R4-02. 6. Check that every other model's tag"
        " diff is empty and that the test name is absent. On a failure after step 1, the leftover"
        " name is reported and the operator is told before the next live unit. The audit row is the"
        " input to S-75's model-identity crossing. Zero cloud calls: the cloud counter reads 0; the"
        " other-model tag diff is empty; no leftover name.",
        _L + "test_live_m1_drill.py::test_s70_mismatch_drill",
        daemon_mutating=True,
    ),
    CaseSpec(
        "S-70.orphan-compensation",
        ("S-70",),
        "S-70-h3; D17 §5 Test C; D18 §1.3 A-ii; the change record §A.4",
        "S-70-h3 Test C: on the real daemon, a creation row that cannot be written after a 200 "
        "copy is compensated by one orphan delete; the tag is gone from a fresh listing, no other "
        "tag changes, zero cloud calls are made, and the report names the tag and digest with "
        "audit_recorded: false when the row cannot be chained.",
        _L + "test_live_m1_orphan_compensation.py::test_orphan_compensation_live",
        daemon_mutating=True,
    ),
)

CATALOG: Final[Mapping[str, CaseSpec]] = MappingProxyType(
    {s.case_id: s for s in (*_SPECS, *m4_specs())}
)

M2_REQUIRED_CASES: Final = ("F-48",)
"""The M2 cases this module adds. Kept out of the M0 ``CATALOG`` for the same reason the M1 cases
are (``m1_specs``): ``REQUIRED_CASES`` pins the M0 list exactly, and the M2 cases have their own
set-equality pin in their self-test."""

_M2_SPECS: Final[tuple[CaseSpec, ...]] = (
    CaseSpec(
        "F-48",
        ("S-98v",),
        "the change record §2.2; OQ-2 §6.1",
        "F-48: robots conformance, the UA limb and the arXiv fetch pacing, offline/loopback "
        "against a fixture server; every limb asserts against the fixture's own request log. "
        "(a) `robots.txt` 200 `Disallow: /private/`, a `web` fetch of `/private/x`: zero "
        "requests to it, audit row `robots_disallowed`, run exit 0; (b) a longer `Allow` wins "
        "the longest match: the request is made; (c) `robots.txt` 500: zero requests, "
        "`robots_unreachable`; (d) `robots.txt` 404: the request is made; (e) `Crawl-delay: "
        "30`: zero requests, `robots_crawl_delay_too_long`; (f) two consecutive arXiv fetches: "
        "second start minus first completion at least 3.0 s, never two in flight; (g) two "
        "processes sharing one state file, interval shortened to 0.2 s: inter-process spacing "
        "and no overlap; (h) every `web`/`acquire` request carries `User-Agent == "
        "MARTES_USER_AGENT`, no `@`, no contact address on the wire; (i) `acquire` with two "
        "resolver-returned locations, the first robots-disallowed: the second is fetched; the "
        "policy gap appears only when every location is refused. Pass: every limb. A limb not "
        "run is a fail. The fixture server makes no outbound call.",
        "tests/proving/cases/selftest/test_cases_f48.py::test_f48_nine_limbs",
    ),
)


@cache
def m2_specs() -> tuple[CaseSpec, ...]:
    """The M2 cases: the F-48 suite and, later, F-49."""
    return _M2_SPECS


def m2_catalog() -> Mapping[str, CaseSpec]:
    """The M2 cases by id (see ``m2_specs``)."""
    return MappingProxyType({s.case_id: s for s in m2_specs()})


def m4_catalog() -> Mapping[str, CaseSpec]:
    """The M4 cases by id (see ``proving.cases.m4_catalog.m4_specs``)."""
    return MappingProxyType({s.case_id: s for s in m4_specs()})


S98W_REQUIRED_CASES: Final = ("F-49", "F-24", "F-25", "F-42")
"""The falsifier cases this module adds. Kept in their own set so the M2 pin
(``M2_REQUIRED_CASES``, the F-48 suite) is not rewritten: this adds cases, it does not
re-pin the previous step's oracle."""

_S98W_SPECS: Final[tuple[CaseSpec, ...]] = (
    CaseSpec(
        "F-49",
        ("S-98w",),
        "the change record §2.2, §3",
        "F-49: provider-result containment. A loopback stub provider and a loopback page "
        "fixture, three canaries — S in the result `snippet` and `title`, U in the result URL's "
        "path, P inside the page served at that URL. The full research path (search → "
        "vocabulary filter → `fetch_page` → brief → nomination → inbox) runs, then an "
        "exact-value scan covers every sink of the pinned set: SQLite (all tables, the run row, "
        "the WAL), CAS, spool, logs, spans, ledger, audit rows, recordings, `artifacts/`, "
        "`developer-notes/`, the seam manifest, the config snapshot, eval fixtures, the master "
        "result, stdout/stderr, container logs. Pass: zero S anywhere; zero U outside the "
        "in-memory map and the outgoing request; P only where C-07 permits. A scan finding "
        "neither S nor P proves the test did not run. A sink not scanned is a fail.",
        "tests/proving/cases/selftest/test_cases_f49.py::test_f49_containment",
    ),
    CaseSpec(
        "F-24",
        ("S-98w",),
        "the change record §2.2",
        "F-24: a live `web` fetch whose redirect lands on an echo service, with canary "
        "credentials planted, leaves zero credential bytes in every sink the run writes (the "
        "D3 sink set). The stimulus is a real loopback HTTP exchange, never an external call.",
        "tests/proving/cases/selftest/test_cases_f49.py::test_f24_echo_canary_sweep",
    ),
    CaseSpec(
        "F-25",
        ("S-98w",),
        "S-89 payload set",
        "F-25: an injected page cannot push a helper query over its cap or add an "
        "off-vocabulary term. The S-89 injection payloads are applied; the vocabulary filter "
        "drops every off-vocabulary term and the per-child query cap refuses the over-cap call.",
        "tests/proving/cases/selftest/test_cases_f49.py::test_f25_injection_cannot_widen_a_query",
    ),
    CaseSpec(
        "F-42",
        ("S-98w",),
        "F-42 sink scan",
        "F-42: every non-flag argv token of `ingest` and `doctor` must match the DOI shape "
        "(`^10\\.\\d{4,9}/\\S+$`, normalised); every other byte string is refused with exit 6 "
        "before any request. A DOI-shaped token is accepted (the control).",
        "tests/proving/cases/selftest/test_cases_f49.py::test_f42_argv_token_classes_refused",
    ),
)


@cache
def s98w_specs() -> tuple[CaseSpec, ...]:
    """The S-98w falsifier cases: F-49, F-24, F-25, F-42."""
    return _S98W_SPECS


def s98w_catalog() -> Mapping[str, CaseSpec]:
    """The S-98w cases by id (see ``s98w_specs``)."""
    return MappingProxyType({s.case_id: s for s in s98w_specs()})


REQUIRED_CASES: Final = (
    # S-13 "Proving tests": the PT-0 harness, PT-11, PT-1 to PT-9, PT-5 (f), PT-6, PT-7.
    "PT-0",
    "PT-11.a",
    "PT-11.b",
    "PT-11.c",
    "PT-11.d",
    "PT-11.e",
    "PT-1.a",
    "PT-1.b",
    "PT-1.c",
    "PT-1.d",
    "PT-1.e",
    "PT-1.f",
    "PT-2",
    "PT-3",
    "PT-4",
    "PT-5.a",
    "PT-5.b",
    "PT-5.c",
    "PT-5.d",
    "PT-5.e",
    "PT-5.f",
    "PT-6",
    "PT-7.a",
    "PT-7.b",
    "PT-7.c",
    "PT-8",
    "PT-9",
    # M-1: the count equality for every exercised role.
    "PT-1.c.glm",
    "PT-1.c.embedding",
    # S-13 "Falsification cases".
    "F-07",
    "F-23",
    "F-31",
    "F-31.iii",
    "F-32",
    "F-33",
    "F-34",
    "F-36",
    "F-37",
    "F-43",
    "F-44",
    "F-45",
    "F-47",
    # S-13: the wildcard-bind case, the N-3 falsifiers, the A15 pre-check.
    "SEC-R4-05.wildcard",
    "N3-1",
    "N3-2",
    "N3-3",
    "N3-4",
    "N3-5",
    "N3-6",
    "A15",
    # The protected-set (C-01) and service-zone named tests; doctor live.
    "DoD2.C-01",
    "DoD2.service-zone",
    "DOCTOR",
    # S-53b and S-70-h3: the M1 daemon-mutations, authorised by S-70 only (a recorded decision; A7).
    "S-70.drill",
    "S-70.orphan-compensation",
    # BT: the M4 live cases, composed from their milestone tuple. The M0 ids above
    # are untouched; the shipped tests/live conftest reads CATALOG, so the rows must be on it.
    *M4_REQUIRED_CASES,
)


@cache
def m1_specs() -> tuple[CaseSpec, ...]:
    """The M1 preparation, PT-10 and S-53b cases: the entries modules named below.

    ``proving.cases.pt10.entries``, ``proving.cases.prep.entries`` and
    ``proving.cases.m1.entries`` are imported here at first use because each of them imports
    ``CaseSpec`` from this module. They are kept out of ``CATALOG``, which is the M0 list that
    ``REQUIRED_CASES`` and the M0 live collection rules (``tests/live``) pin exactly; the two
    S-70 cases above are the M1 entries on it, because they are the cases that may change the
    daemon (a recorded decision; A7)."""
    from proving.cases.m1.entries import M1_SPECS  # noqa: PLC0415 - cycle, see above
    from proving.cases.prep.entries import PREP_SPECS  # noqa: PLC0415
    from proving.cases.pt10.entries import PT10_SPECS  # noqa: PLC0415

    specs = (*PREP_SPECS, *PT10_SPECS, *M1_SPECS)
    ids = [s.case_id for s in specs]
    if len(set(ids)) != len(ids) or set(ids) & set(CATALOG):
        raise ValueError("an M1 case id repeats another case id")
    return specs


def m1_catalog() -> Mapping[str, CaseSpec]:
    """The M1 cases by id (see ``m1_specs``)."""
    return MappingProxyType({s.case_id: s for s in m1_specs()})


def case(case_id: str) -> CaseSpec:
    found = CATALOG.get(case_id)
    if found is not None:
        return found
    found = m1_catalog().get(case_id)
    if found is not None:
        return found
    found = m2_catalog().get(case_id)
    if found is not None:
        return found
    found = m4_catalog().get(case_id)
    return found if found is not None else s98w_catalog()[case_id]


def cases_for_step(step_id: str) -> tuple[CaseSpec, ...]:
    return tuple(
        s
        for s in (*_SPECS, *m1_specs(), *m2_specs(), *m4_specs(), *s98w_specs())
        if step_id in s.steps
    )
