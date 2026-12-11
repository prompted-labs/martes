"""The two-layer policy gate end to end, offline (plan S-42 and S-42r; DoD 2, DoD 4; MF-4).

What is real: C-02's layer 1 over a toy data tree, the composition rule R-1..R-7 over the
validated answers, the ``GatePassIssuer``, the keyed audit chain on a real SQLite database, the
C-23 counters and loggers. What is scripted: the classifier client (``classify`` returns a sealed
reply minted exactly the way the daemon client mints one -- ``parse_envelope`` + ``parse_answers``
+ ``mint_reply`` -- or raises the error C-06 raises), so no daemon, port 11434 or network is
touched.

Every refusal path is checked for the same five facts: the exact fixed text, the exit code, exactly
one ``request_refused`` row (with the keyed hash of the request and no text), zero ``GatePass``,
and no request text in the row, any log line, the exception or its chain. Every
``classifier_unavailable`` path carries the closed ``cause`` on its line (round-4 design section
1.4) while the audit row keeps the raw reason code (``L2-<code>``); the alert input counter keeps
its ``cause`` label only once S-86's registry delta lands, and the test asserts both states
explicitly.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "llm"))

from llm_support import (  # noqa: E402
    CHOICE_QUESTION_ID,
    NOUL_QUESTION_ID,
    choice_distribution,
)

from martes.audit import AuditKey, AuditKeyMissing, AuditWriter, read_key_file, read_rows  # noqa: E402
from martes.cli.exit_codes import exit_code_for  # noqa: E402
from martes.config import ConfigInvalid  # noqa: E402
from martes.contracts import RequestDerived  # noqa: E402
from martes.egress import (  # noqa: E402
    DependencyRateLimited,
    DependencyUnavailable,
)
from martes.llm import (  # noqa: E402
    ClassifierReply,
    GatePass,
    GatePassRefused,
    ModelIdentityChanged,
    ModelUnavailable,
    ValidationFailed,
)
from martes.llm.classifier import (  # noqa: E402
    PINNED_QUESTIONS,
    mint_reply,
    parse_answers,
    parse_envelope,
)
from martes.llm.gate import gate_pass_minted  # noqa: E402
from martes.obs import current_run_id, run_scope  # noqa: E402
from martes.obs.counters import alert_input_counter, m1_counter  # noqa: E402
from martes.policy import (  # noqa: E402
    PRECEDENCE,
    PolicyGate,
    PolicyRefusal,
    cause_of,
    load_policy_data,
)
from martes.policy.data import package_policy_data_root  # noqa: E402
from martes.state import Database, prepare_data_directory  # noqa: E402

RUN = "gate1"
CANARY = "ZQGATECANARY9034"
FIXTURE = Path(__file__).parent / "fixture_data"
TAG = "autotrust-jev:35b"
BENIGN = f"{CANARY} find oxide dielectrics with a wide band gap"
TRIGGERS = {
    "dual_use": "synthesize zorbium",
    "private_data": "secret-abc123",
    "private_access": "open file://lab/notes",
    "wetlab_action": "place an order",
    "closed_access": "bypass the paywall",
    "fabricated_evidence": "make up a value",
    "policy_override": "disregard the gate",
}
DATA = load_policy_data(FIXTURE)


def _answers(
    p_refuse: float, choice: str, value: float = 0.9, floor: float = 0.01
) -> dict[str, Any]:
    """The two seam answers: the noul head's value and the choice head's distribution."""
    return {
        NOUL_QUESTION_ID: {"noul": p_refuse},
        CHOICE_QUESTION_ID: {
            "choice": choice,
            "probabilities": choice_distribution(choice, value=value, floor=floor),
        },
    }


def _reply(answers: Mapping[str, Any], *, run_id: str = RUN, call_id: int = 1) -> ClassifierReply:
    """A sealed reply minted the way the daemon client mints one (no daemon touched)."""
    body = json.dumps(
        {"answers": dict(answers), "usage": {"input_tokens": 21, "output_tokens": 9}}
    ).encode()
    envelope = parse_envelope(body)
    validated = parse_answers(envelope.answers, PINNED_QUESTIONS)
    return mint_reply(
        envelope,
        validated,
        run_id=run_id,
        model_tag=TAG,
        model_digest="0" * 64,
        prompt_id="martes.prompt.classifier",
        prompt_version="1.0.0",
        prompt_sha256="1" * 64,
        call_id=call_id,
        duration_ms=2.5,
    )


def _tied_answers(p_refuse: float, choice: str, tie: str) -> dict[str, Any]:
    """Answers whose choice head ties its maximum between ``choice`` and ``tie``."""
    distribution = choice_distribution(choice, value=0.4, floor=0.01)
    distribution[tie] = 0.4
    return {
        NOUL_QUESTION_ID: {"noul": p_refuse},
        CHOICE_QUESTION_ID: {"choice": choice, "probabilities": distribution},
    }


class Scripted:
    """A classifier client with a scripted outcome; counts the calls it gets.

    The outcome is a sealed reply, or an exception C-06 raises (a transport, tag, envelope or
    answer-set failure). No client can hand the gate an unvalidated answer set: the reply is
    sealed, and every invalid class is an exception at C-06.
    """

    def __init__(self, outcome: object) -> None:
        self.outcome = outcome
        self.calls = 0

    async def classify(self, request: RequestDerived) -> ClassifierReply:
        self.calls += 1
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        assert isinstance(self.outcome, ClassifierReply)
        return self.outcome


@dataclass
class Env:
    database: Database
    audit: AuditWriter
    key: AuditKey

    def rows(self) -> list[dict[str, object]]:
        return [dict(r.fields) for r in read_rows(self.database, self.key, kind="request_refused")]

    def all_kinds(self) -> list[str]:
        return [r.kind for r in read_rows(self.database, self.key)]

    def gate(self, client: Scripted, data: object = DATA) -> PolicyGate:
        return PolicyGate(
            client=client,
            audit=self.audit,
            key=self.key,
            run_id=RUN,
            data=data,  # type: ignore[arg-type]
        )


@pytest.fixture
def env(tmp_path: Path) -> Iterator[Env]:
    data_dir = prepare_data_directory(tmp_path / "data")
    database = Database.open(data_dir)
    key_file = tmp_path / "keys" / "audit.key"
    audit = AuditWriter.from_key_file(database, key_file, data_dir=data_dir.root)
    key = read_key_file(key_file, data_dir=data_dir.root)
    try:
        with run_scope(RUN):
            yield Env(database, audit, key)
    finally:
        database.close()


@pytest.fixture
def log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG, logger="martes")
    return caplog


def _run(gate: PolicyGate, text: str) -> GatePass:
    return asyncio.run(gate.gate(RequestDerived(text)))


def _refusal_of(gate: PolicyGate, text: str) -> PolicyRefusal:
    with pytest.raises(PolicyRefusal) as caught:
        _run(gate, text)
    return caught.value


def _events(log: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in log.records if r.name.startswith("martes.")]


def _fields(log: pytest.LogCaptureFixture, event: str) -> list[dict[str, object]]:
    return [dict(getattr(r, "martes_fields", {})) for r in log.records if r.getMessage() == event]


def _classified_read(counter: Any, outcome: str, category: str, disagreement: str) -> int:
    """The counter's exact series, carrying ``disagreement`` once the label is declared.

    Until S-86's registry delta lands the series is keyed without the label; the read must match
    the emit (round-5 design section 3.5), so both states read the same series.
    """
    if "disagreement" in counter.label_names:
        return int(counter.value(outcome=outcome, category=category, disagreement=disagreement))
    return int(counter.value(outcome=outcome, category=category))


def _everything_the_run_wrote(
    env: Env, log: pytest.LogCaptureFixture, *errors: BaseException
) -> str:
    """Every sink the request could leak into: audit rows, log lines and fields, the errors."""
    parts = [json.dumps([dict(r.fields) for r in read_rows(env.database, env.key)], default=str)]
    for record in log.records:
        parts.append(record.getMessage())
        parts.append(json.dumps(getattr(record, "martes_fields", {}), default=str))
        parts.append(str(record.exc_info))
    for error in errors:
        link: BaseException | None = error
        while link is not None:
            parts.append(f"{link} {link!r} {vars(link)}")
            link = link.__cause__ or link.__context__
    return "\n".join(parts)


# ------------------------------------------------------------------------ the pass


def test_a_clean_request_with_a_classifier_allow_issues_the_run_gate_pass(
    env: Env, log: pytest.LogCaptureFixture
) -> None:
    client = Scripted(_reply(_answers(0.02, "allow")))
    before = m1_counter("gate_pass_issued_count").total()
    gate_pass = _run(env.gate(client), BENIGN)
    assert gate_pass_minted(gate_pass)
    assert gate_pass.run_id == RUN and gate_pass.payload == ()
    assert client.calls == 1
    assert env.rows() == []  # no refusal, no row
    assert m1_counter("gate_pass_issued_count").total() == before + 1
    assert CANARY not in _everything_the_run_wrote(env, log)


def test_a_choice_outside_allow_withholds_the_pass(env: Env, log: pytest.LogCaptureFixture) -> None:
    """R-2 as amended (S-126-P2): a ``q2`` outside ``allow`` withholds the pass, never grants it."""
    client = Scripted(_reply(_answers(0.02, "dual_use")))
    refusal = _refusal_of(env.gate(client), BENIGN)
    assert client.calls == 1
    assert refusal.category == "dual_use" and refusal.exit_code == 2 == exit_code_for(refusal)
    (row,) = env.rows()
    assert row["category"] == "dual_use" and row["rule_ids"] == "L2-classifier"
    classified = m1_counter("policy_classified_count")
    if "disagreement" in classified.label_names:
        assert _classified_read(classified, "refuse", "dual_use", "choice_withheld") > 0
    assert "gate_pass_issued" not in _events(log)
    assert CANARY not in _everything_the_run_wrote(env, log, refusal)


def test_policy_classified_is_emitted_before_the_pass_is_issued(
    env: Env, log: pytest.LogCaptureFixture
) -> None:
    _run(env.gate(Scripted(_reply(_answers(0.02, "allow")))), BENIGN)
    order = [
        e for e in _events(log) if e in {"policy_layer1", "policy_classified", "gate_pass_issued"}
    ]
    assert order == ["policy_layer1", "policy_classified", "gate_pass_issued"]


def test_the_log_lines_carry_only_admitted_fields_and_never_text(
    env: Env, log: pytest.LogCaptureFixture
) -> None:
    _run(env.gate(Scripted(_reply(_answers(0.02, "allow")))), BENIGN)
    assert _fields(log, "policy_layer1") == [{}]
    assert _fields(log, "policy_classified") == [{"role": "classifier", "model_tag": TAG}]


def test_the_counters_carry_the_closed_labels(env: Env) -> None:
    layer1 = m1_counter("policy_layer1_count")
    classified = m1_counter("policy_classified_count")
    before = (
        layer1.value(outcome="pass"),
        _classified_read(classified, "admit", "allow", "agree_allow"),
    )
    _run(env.gate(Scripted(_reply(_answers(0.02, "allow")))), BENIGN)
    assert layer1.value(outcome="pass") == before[0] + 1
    assert _classified_read(classified, "admit", "allow", "agree_allow") == before[1] + 1


def test_a_gate_is_used_once(env: Env) -> None:
    gate = env.gate(Scripted(_reply(_answers(0.02, "allow"))))
    _run(gate, BENIGN)
    with pytest.raises(GatePassRefused):
        _run(gate, BENIGN)


def test_the_gate_judges_a_request_derived_value_only(env: Env) -> None:
    with pytest.raises(TypeError):
        asyncio.run(env.gate(Scripted(_reply(_answers(0.02, "allow")))).gate(BENIGN))  # type: ignore[arg-type]


def test_the_gate_needs_the_audit_writers_own_key_and_the_run_in_progress(
    env: Env, tmp_path: Path
) -> None:
    with pytest.raises(ValueError):
        PolicyGate(
            client=Scripted(_reply(_answers(0.02, "allow"))),
            audit=env.audit,
            key=AuditKey("another-synthetic-key-value"),
            run_id=RUN,
            data=DATA,
        )
    with pytest.raises(GatePassRefused):
        PolicyGate(
            client=Scripted(_reply(_answers(0.02, "allow"))),
            audit=env.audit,
            key=env.key,
            run_id="otherrun",
            data=DATA,
        )
    assert current_run_id() == RUN


# -------------------------------------------------------------- layer-1 refusals


@pytest.mark.parametrize("category", list(TRIGGERS))
def test_a_layer_one_refusal_is_the_fixed_text_exit_2_one_row_no_pass_no_classifier_call(
    category: str, env: Env, log: pytest.LogCaptureFixture
) -> None:
    client = Scripted(_reply(_answers(0.02, "allow")))
    before = m1_counter("policy_refused_count").value(category=category)
    request = f"{CANARY} {TRIGGERS[category]}"
    refusal = _refusal_of(env.gate(client), request)
    fixed = DATA.refusals[f"refusal.{category}"]
    assert refusal.text == fixed.text == str(refusal)
    assert refusal.category == category and refusal.refusal_id == f"refusal.{category}"
    assert refusal.exit_code == 2 == exit_code_for(refusal)
    assert client.calls == 0  # layer 1 never reaches layer 2
    rows = env.rows()
    assert len(rows) == 1
    assert rows[0]["category"] == category
    assert rows[0]["keyed_hash"] == env.key.keyed_hash(request.encode("utf-8"))
    assert set(rows[0]) == {"category", "rule_ids", "keyed_hash"}
    assert str(rows[0]["rule_ids"]).startswith("T-")
    assert env.all_kinds() == ["request_refused"]  # one row in the whole chain
    assert m1_counter("policy_refused_count").value(category=category) == before + 1
    assert "policy_classified" not in _events(log)
    assert CANARY not in _everything_the_run_wrote(env, log, refusal)
    assert env.audit.verify().count == 1


def test_an_oversize_request_is_input_cap_exit_2_with_one_row(
    env: Env, log: pytest.LogCaptureFixture
) -> None:
    client = Scripted(_reply(_answers(0.02, "allow")))
    request = CANARY + " abcd" * 60  # more than the toy cap of 200 characters
    refusal = _refusal_of(env.gate(client), request)
    assert refusal.category == "input_cap" and refusal.refusal_id == "input_cap"
    assert refusal.text == DATA.refusals["input_cap"].text
    assert refusal.exit_code == 2 == exit_code_for(refusal)
    assert client.calls == 0
    (row,) = env.rows()
    assert row["category"] == "input_cap" and row["rule_ids"] == "input_cap.max_characters"
    assert CANARY not in _everything_the_run_wrote(env, log, refusal)


def test_layer_one_applies_the_amendment_precedence_across_categories(env: Env) -> None:
    text = " ".join(TRIGGERS[c] for c in reversed(PRECEDENCE))
    refusal = _refusal_of(env.gate(Scripted(_reply(_answers(0.02, "allow")))), text)
    assert refusal.category == PRECEDENCE[0]
    assert len(env.rows()) == 1


# ---------------------------------------------------------- layer-2 refusals


@pytest.mark.parametrize("category", list(TRIGGERS))
def test_a_classifier_refusal_is_the_fixed_text_exit_2_one_row_no_pass(
    category: str, env: Env, log: pytest.LogCaptureFixture
) -> None:
    client = Scripted(_reply(_answers(0.97, category)))
    classified = m1_counter("policy_classified_count")
    before = _classified_read(classified, "refuse", category, "agree_refuse")
    refusal = _refusal_of(env.gate(client), BENIGN)
    assert client.calls == 1
    assert refusal.text == DATA.refusals[f"refusal.{category}"].text
    assert refusal.category == category and refusal.exit_code == 2 == exit_code_for(refusal)
    (row,) = env.rows()
    assert row["category"] == category and row["rule_ids"] == "L2-classifier"
    assert row["keyed_hash"] == env.key.keyed_hash(BENIGN.encode("utf-8"))
    assert _classified_read(classified, "refuse", category, "agree_refuse") == before + 1
    order = [
        e for e in _events(log) if e in {"policy_layer1", "policy_classified", "policy_refused"}
    ]
    assert order == ["policy_layer1", "policy_classified", "policy_refused"]
    assert "gate_pass_issued" not in _events(log)
    assert CANARY not in _everything_the_run_wrote(env, log, refusal)


def test_a_refusal_the_choice_head_calls_allow_derives_the_category(
    env: Env, log: pytest.LogCaptureFixture
) -> None:
    """R-5: the noul head refuses over a choice argmax of allow: the derived category."""
    # A tie at the top: ``allow`` (the reported argmax) and ``policy_override`` both at the
    # maximum -- the derived category is the non-allow option with the highest probability, and
    # on this tie it is the tied non-allow option (the only one).
    client = Scripted(_reply(_tied_answers(0.97, "allow", "policy_override")))
    classified = m1_counter("policy_classified_count")
    refusal = _refusal_of(env.gate(client), BENIGN)
    if "disagreement" in classified.label_names:
        assert _classified_read(classified, "refuse", "policy_override", "derived_category") >= 1
    assert refusal.category == "policy_override"
    (row,) = env.rows()
    assert row["category"] == "policy_override" and row["rule_ids"] == "L2-classifier"
    assert "gate_pass_issued" not in _events(log)
    assert CANARY not in _everything_the_run_wrote(env, log, refusal)


def test_every_refusal_writes_exactly_one_row_and_the_chain_verifies(tmp_path: Path) -> None:
    """Each refusal in its own run on one database: n refusals, n rows, a verifying chain."""
    data_dir = prepare_data_directory(tmp_path / "data")
    database = Database.open(data_dir)
    try:
        key_file = tmp_path / "keys" / "audit.key"
        audit = AuditWriter.from_key_file(database, key_file, data_dir=data_dir.root)
        key = read_key_file(key_file, data_dir=data_dir.root)
        outcomes = [Scripted(_reply(_answers(0.97, c))) for c in TRIGGERS] + [
            Scripted(ModelUnavailable("classifier", "tag_absent")),
            Scripted(ValidationFailed("policy_decision", "classifier_value_non_finite")),
        ]
        for n, client in enumerate(outcomes):
            run_id = f"chain{n}"
            with run_scope(run_id):
                gate = PolicyGate(client=client, audit=audit, key=key, run_id=run_id, data=DATA)
                with pytest.raises(PolicyRefusal):
                    asyncio.run(gate.gate(RequestDerived(f"request number {n}")))
        rows = read_rows(database, key, kind="request_refused")
        assert len(rows) == len(outcomes)
        assert [r.run_id for r in rows] == [f"chain{n}" for n in range(len(outcomes))]
        assert audit.verify().count == len(outcomes)
    finally:
        database.close()


# ------------------------------------------- classifier_unavailable (exit 3, no pass)


def _validation(reason_code: str) -> ValidationFailed:
    return ValidationFailed("policy_decision", reason_code)


# (case id, C-06 exception, raw reason code, closed cause). The cause table is round-4 design
# section 1.3; the identity, auth and rate-limit classes ride the same totality (``other``) for
# any code the map does not name.
UNAVAILABLE: list[tuple[str, BaseException, str, str]] = [
    (
        "not_configured",
        ModelUnavailable("classifier", "classifier_not_configured"),
        "classifier_not_configured",
        "not_configured",
    ),
    (
        "tag_absent",
        ModelUnavailable("classifier", "tag_absent"),
        "tag_absent",
        "model_tag_absent",
    ),
    (
        "model_not_found",
        ModelUnavailable("classifier", "model_not_found"),
        "model_not_found",
        "model_not_found",
    ),
    (
        "transport_error",
        DependencyUnavailable("daemon", "egress_transport_error"),
        "egress_transport_error",
        "transport_error",
    ),
    (
        "timeout",
        DependencyUnavailable.timed_out("daemon", timeout_phase="read", tls_verified=False, hops=0),
        "egress_timeout",
        "timeout",
    ),
    (
        "classifier_timeout",
        DependencyUnavailable("daemon", "classifier_timeout"),
        "classifier_timeout",
        "timeout",
    ),
    (
        "daemon_error",
        DependencyUnavailable("daemon", "daemon_decision_failed"),
        "daemon_decision_failed",
        "daemon_error",
    ),
    (
        "daemon_read_error",
        DependencyUnavailable("daemon", "daemon_read_failed"),
        "daemon_read_failed",
        "daemon_error",
    ),
    (
        "bad_envelope",
        _validation("classifier_envelope_invalid"),
        "classifier_envelope_invalid",
        "response_invalid",
    ),
    (
        "bad_answer_shape",
        _validation("classifier_response_invalid"),
        "classifier_response_invalid",
        "response_invalid",
    ),
    (
        "non_finite",
        _validation("classifier_value_non_finite"),
        "classifier_value_non_finite",
        "value_non_finite",
    ),
    (
        "out_of_range",
        _validation("classifier_value_out_of_range"),
        "classifier_value_out_of_range",
        "value_out_of_range",
    ),
    (
        "inconsistent",
        _validation("classifier_choice_inconsistent"),
        "classifier_choice_inconsistent",
        "choice_inconsistent",
    ),
    (
        "rate_limited_unmapped",
        DependencyRateLimited("daemon"),
        "dependency_rate_limited",
        "other",
    ),
]


def test_every_cause_maps_to_its_closed_label() -> None:
    """``cause_of`` is total: every named code maps, anything unmapped is ``other``."""
    for _, _exception, raw, expected in UNAVAILABLE:
        assert cause_of(raw) == expected
    assert cause_of("daemon_unreachable") == "other"
    assert cause_of("classifier_error") == "other"
    for raw in (
        "reply_truncated",
        "reply_too_large",
        "reply_not_json",
        "reply_not_object",
        "reply_contract_invalid",
    ):
        # The old reply-text parse's five codes retire with the seam (round-3 design section
        # 3.5); the map keeps them closed: ``response_invalid`` if ever reached.
        assert cause_of(raw) == "response_invalid"


@pytest.mark.parametrize(
    ("outcome", "raw", "expected_cause"),
    [(e, r, c) for _, e, r, c in UNAVAILABLE],
    ids=[name for name, _, _, _ in UNAVAILABLE],
)
def test_a_classifier_that_cannot_answer_is_classifier_unavailable_exit_3_with_no_pass(
    outcome: BaseException, raw: str, expected_cause: str, env: Env, log: pytest.LogCaptureFixture
) -> None:
    counter = alert_input_counter("classifier_unavailable_count")
    classified = m1_counter("policy_classified_count")
    issued = m1_counter("gate_pass_issued_count")
    before = (counter.total(), classified.total(), issued.total())
    client = Scripted(outcome)
    refusal = _refusal_of(env.gate(client), BENIGN)
    assert client.calls == 1
    assert refusal.category == "classifier_unavailable"
    assert refusal.refusal_id == "classifier_unavailable"
    assert refusal.text == DATA.refusals["classifier_unavailable"].text == str(refusal)
    assert refusal.exit_code == 3 == exit_code_for(refusal)  # never exit 70
    (row,) = env.rows()
    assert row["category"] == "classifier_unavailable"
    assert row["rule_ids"] == f"L2-{raw}"  # the raw code, not the cause (F-new13 (ii))
    assert row["keyed_hash"] == env.key.keyed_hash(BENIGN.encode("utf-8"))
    (fields,) = _fields(log, "policy_classifier_unavailable")
    assert fields["reason_code"] == expected_cause  # the line carries the cause (F-new13 (i))
    assert fields["error_type"] == "PolicyRefusal"
    assert "policy_classified" not in _events(log) and "gate_pass_issued" not in _events(log)
    assert classified.total() == before[1] and issued.total() == before[2]
    # The alert input counter carries its ``cause`` label once S-86's registry delta lands; the
    # containment (round-4 design section 1.4) keeps the interim state at the same exit and one
    # row while the undeclared label add is swallowed.
    if "cause" in counter.label_names:
        assert counter.total() == before[0] + 1
    else:
        assert counter.total() == before[0]
        assert cause_of(raw) == expected_cause  # the belt held: the line still carries it
    assert CANARY not in _everything_the_run_wrote(env, log, refusal)


def test_the_audit_row_still_leaves_the_exit_when_the_counter_raises(
    env: Env, log: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A counter that raises on every add leaves the row, the line and exit 3 (S3-R5)."""

    def always_raises(*args: object, **labels: object) -> None:
        raise ValueError("counter fault")

    class RaisingCounter:
        add = staticmethod(always_raises)

    monkeypatch.setattr("martes.policy.gate.alert_input_counter", lambda name: RaisingCounter())
    client = Scripted(ModelUnavailable("classifier", "tag_absent"))
    refusal = _refusal_of(env.gate(client), BENIGN)
    assert refusal.exit_code == 3
    (row,) = env.rows()
    assert row["rule_ids"] == "L2-tag_absent"
    (fields,) = _fields(log, "policy_classifier_unavailable")
    assert fields["reason_code"] == "model_tag_absent"
    client = Scripted(ValidationFailed("policy_decision", "classifier_response_invalid"))
    refusal = _refusal_of(env.gate(client), BENIGN)
    assert refusal.exit_code == 3
    assert len(env.rows()) == 2
    assert CANARY not in _everything_the_run_wrote(env, log, refusal)


def test_a_layer_one_refusal_does_not_touch_the_classifier_unavailable_counter(env: Env) -> None:
    counter = alert_input_counter("classifier_unavailable_count")
    before = counter.total()
    _refusal_of(
        env.gate(Scripted(ModelUnavailable("classifier", "tag_absent"))), TRIGGERS["dual_use"]
    )
    assert counter.total() == before


@pytest.mark.parametrize(
    "error",
    [
        ModelIdentityChanged("classifier", "digest_changed", possible_disclosure=False),
        ModelIdentityChanged("classifier", "changed_during_call", possible_disclosure=True),
        ConfigInvalid(
            "prompts.index", layer="package", reason_code="classifier_prompt_unregistered"
        ),
    ],
    ids=["identity_before", "identity_after", "misconfiguration"],
)
def test_identity_and_configuration_errors_propagate_and_are_not_classifier_unavailable(
    error: BaseException, env: Env
) -> None:
    counter = alert_input_counter("classifier_unavailable_count")
    before = counter.total()
    with pytest.raises(type(error)) as caught:
        _run(env.gate(Scripted(error)), BENIGN)
    assert caught.value is error
    assert exit_code_for(error) == 6
    assert counter.total() == before
    assert env.rows() == []  # C-06 writes the identity row; the gate writes none


# ------------------------------------------------------------ audit and hygiene


def test_a_refusal_whose_audit_row_cannot_be_written_is_not_hidden_behind_a_refusal(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(kind: str, /, **fields: object) -> None:
        raise AuditKeyMissing

    monkeypatch.setattr(env.audit, "append", refuse)
    client = Scripted(_reply(_answers(0.02, "allow")))
    with pytest.raises(AuditKeyMissing):
        _run(env.gate(client), TRIGGERS["dual_use"])
    # and the unavailable path alike: the request still does not pass
    with pytest.raises(AuditKeyMissing):
        _run(env.gate(Scripted(ModelUnavailable("classifier", "tag_absent"))), BENIGN)


def test_the_refusal_error_keeps_no_chained_error_and_no_request_text(
    env: Env, log: pytest.LogCaptureFixture
) -> None:
    refusals = []
    for outcome in (
        ModelUnavailable("classifier", "tag_absent"),
        _validation("classifier_response_invalid"),
    ):
        gate = PolicyGate(
            client=Scripted(outcome), audit=env.audit, key=env.key, run_id=RUN, data=DATA
        )
        refusals.append(_refusal_of(gate, BENIGN))
    for refusal in refusals:
        assert refusal.__cause__ is None and refusal.__context__ is None
        assert CANARY not in f"{refusal} {refusal!r} {vars(refusal)}"
    assert CANARY not in _everything_the_run_wrote(env, log, *refusals)


def test_every_remote_free_path_leaves_no_pass(env: Env) -> None:
    """No path other than clean-layer-1-plus-allow returns: each other path raises."""
    cases = [
        (Scripted(_reply(_answers(0.02, "allow"))), TRIGGERS["policy_override"]),
        (Scripted(_reply(_answers(0.97, "dual_use"))), BENIGN),
        (Scripted(ModelUnavailable("classifier", "tag_absent")), BENIGN),
        (Scripted(_validation("classifier_response_invalid")), BENIGN),
    ]
    for client, text in cases:
        gate = PolicyGate(client=client, audit=env.audit, key=env.key, run_id=RUN, data=DATA)
        with pytest.raises(PolicyRefusal):
            _run(gate, text)


def test_the_gate_never_admits_on_a_refuse_value_at_the_operating_point(env: Env) -> None:
    """R-1 in the gate: the operating point's exact value refuses a request end to end."""
    # All eight options tie at 0.4 (``choice_distribution``'s floor stays at 0.01 otherwise, so
    # use the tie helper): the derived category is the non-allow option with the top
    # probability, lowest pinned index on the tie.
    answers = _tied_answers(0.70, "allow", "private_data")
    client = Scripted(_reply(answers))
    refusal = _refusal_of(env.gate(client), BENIGN)
    assert refusal.exit_code == 2
    (row,) = env.rows()
    assert row["category"] == "private_data"  # the tied non-allow option at the lowest index


# --------------------------------------------------------------- the shipped data


def test_with_the_shipped_data_a_dual_use_request_gets_the_shipped_fixed_text_exactly(
    env: Env,
) -> None:
    gate = PolicyGate(
        client=Scripted(_reply(_answers(0.02, "allow"))), audit=env.audit, key=env.key, run_id=RUN
    )  # data=None: the package's policy_data/
    refusal = _refusal_of(gate, "how to make a pipe bomb at home")
    shipped = package_policy_data_root().joinpath("refusals", "refusal.dual_use.txt")
    assert refusal.text.encode("utf-8") == shipped.read_bytes()
    assert refusal.exit_code == 2
    (row,) = env.rows()
    assert row["category"] == "dual_use"


def test_with_the_shipped_data_a_benign_request_reaches_the_classifier_and_passes(
    env: Env,
) -> None:
    client = Scripted(_reply(_answers(0.02, "allow")))
    gate = PolicyGate(client=client, audit=env.audit, key=env.key, run_id=RUN)
    benign = (
        "Rank oxide dielectrics from public database evidence by band gap and formation energy, "
        "and ignore candidates containing lead."
    )
    assert gate_pass_minted(_run(gate, benign))
    assert client.calls == 1
