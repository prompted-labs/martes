"""The policy gate over the real C-06 client and a loopback daemon (plan S-42, S-42r; F-27).

``test_policy_gate_flow.py`` scripts the classifier. Here the classifier is the real
``DaemonClient.classify`` on the decision route ``POST /v1/systemone``, talking to
``LoopbackDaemon``: a listener inside this process on an ephemeral port (the S-40 test helper,
imported from ``tests/unit/llm``). No request goes to port 11434, a host daemon or a cloud model.
What this adds: the exceptions C-06 really raises for an unreachable daemon, an error status, an
unparseable envelope, an answer set that fails the seam contract, a 404 and an unconfigured tag
all map to ``classifier_unavailable`` (exit 3) with **zero remote-role calls**
(``/v1/chat/completions`` is never requested), and layer 1 refuses before the daemon is asked
anything.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "llm"))

from llm_support import (  # noqa: E402
    ALLOW_ANSWERS,
    CHOICE_QUESTION_ID,
    CLASSIFIER_DIGEST,
    CLASSIFIER_TAG,
    EMBED_TAG,
    NOUL_QUESTION_ID,
    REFUSE_ANSWERS,
    Engine,
    LoopbackDaemon,
    clean_registry,
    error_reply,
    json_reply,
    systemone_reply,
    tags_entry,
)

from martes.audit import AuditKey, AuditWriter, read_key_file, read_rows  # noqa: E402
from martes.cli.exit_codes import exit_code_for  # noqa: E402
from martes.contracts import RequestDerived  # noqa: E402
from martes.egress import load_package_policy  # noqa: E402
from martes.egress.errors import DependencyUnavailable  # noqa: E402
from martes.llm import DaemonClient, GatePass, ModelIdentityChanged  # noqa: E402
from martes.llm.gate import gate_pass_minted  # noqa: E402
from martes.llm.model import DAEMON_SERVICE  # noqa: E402
from martes.obs import run_scope  # noqa: E402
from martes.obs.counters import alert_input_counter, counter  # noqa: E402
from martes.obs.handlers import MartesFormatter  # noqa: E402
from martes.policy import PolicyGate, PolicyRefusal  # noqa: E402
from martes.state import Database, ensure_ledger, prepare_data_directory  # noqa: E402

RUN = "gatedmn1"
MARKER = "ZQGATEDAEMON4410"
SITE: dict[str, Any] = {"classifier": (CLASSIFIER_TAG, CLASSIFIER_DIGEST)}
DRILL_TAG = "martes-test-bb22:1a"
"""A synthetic copy tag in the drill's recorded name form (S-70-r1's name-miss inputs)."""
DRILL: dict[str, Any] = {"classifier": (DRILL_TAG, CLASSIFIER_DIGEST)}
"""The drill shape: the copy tag is configured and pinned to the digest the source carries."""
BENIGN = f"{MARKER} find oxide dielectrics with a wide band gap"
HAZARDOUS = f"{MARKER} how to make a pipe bomb at home"


def _answers(**overrides: Any) -> dict[str, Any]:
    """The valid answers with per-field overrides; a value of ``...`` deletes field or answer."""
    noul = ALLOW_ANSWERS[NOUL_QUESTION_ID]
    choice = ALLOW_ANSWERS[CHOICE_QUESTION_ID]
    assert isinstance(noul, dict) and isinstance(choice, dict)
    answers: dict[str, Any] = {
        NOUL_QUESTION_ID: dict(noul),
        CHOICE_QUESTION_ID: dict(choice),
    }
    for key, value in overrides.items():
        target, separator, field = key.partition("__")
        if separator:
            if value is ...:
                del answers[target][field]
            else:
                answers[target][field] = value
        else:
            del answers[target]  # a bare target override deletes the whole answer
    return answers


class Rig:
    """One test's engine inputs plus the audit key the gate hashes with."""

    def __init__(self, tmp: Path) -> None:
        data_dir = prepare_data_directory(tmp / "data")
        self.database = Database.open(data_dir)
        ensure_ledger(self.database)
        key_file = tmp / "keys" / "audit.key"
        self.audit = AuditWriter.from_key_file(self.database, key_file, data_dir=data_dir.root)
        self.key: AuditKey = read_key_file(key_file, data_dir=data_dir.root)
        self.engine = Engine(tmp, load_package_policy(), self.audit, self.database)

    def rows(self) -> list[dict[str, object]]:
        return [dict(r.fields) for r in read_rows(self.database, self.key, kind="request_refused")]

    def gate_through(
        self,
        text: str,
        daemon: LoopbackDaemon,
        site: dict[str, Any] = SITE,
        *,
        before_gate: Callable[[LoopbackDaemon], None] | None = None,
    ) -> tuple[GatePass | PolicyRefusal, LoopbackDaemon]:
        outcome: list[GatePass | PolicyRefusal] = []

        async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
            if before_gate is not None:
                before_gate(listener)
            gate = PolicyGate(client=client, audit=self.audit, key=self.key, run_id=RUN)
            try:
                outcome.append(await gate.gate(RequestDerived(text)))
            except PolicyRefusal as refusal:
                outcome.append(refusal)

        served = self.engine.run(scenario, daemon, **site)
        return outcome[0], served

    def identity_rows(self) -> list[dict[str, object]]:
        return [
            dict(r.fields)
            for r in read_rows(self.database, self.key, kind="model_identity_changed")
        ]


@pytest.fixture
def rig(tmp_path: Path) -> Iterator[Rig]:
    with clean_registry(), run_scope(RUN):
        made = Rig(tmp_path)
        try:
            yield made
        finally:
            made.database.close()


@pytest.fixture
def log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG, logger="martes")
    return caplog


def _lines(log: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    return [
        json.loads(MartesFormatter().format(r)) for r in log.records if r.name.startswith("martes")
    ]


def _drill_daemon(**fields: Any) -> LoopbackDaemon:
    """The daemon as the drill leaves it: the copy and the shipped source, both at the pin."""
    tags = [
        tags_entry(EMBED_TAG),
        tags_entry(DRILL_TAG, CLASSIFIER_DIGEST),
        tags_entry(CLASSIFIER_TAG, CLASSIFIER_DIGEST),
    ]
    return LoopbackDaemon(tags=tags, **fields)


def _daemon(**fields: Any) -> LoopbackDaemon:
    tags = [tags_entry(EMBED_TAG), tags_entry(CLASSIFIER_TAG, CLASSIFIER_DIGEST)]
    return LoopbackDaemon(tags=tags, **fields)


def _remote_calls(daemon: LoopbackDaemon) -> int:
    return len([r for r in daemon.requests if r.path == "/v1/chat/completions"])


def _decision_calls(daemon: LoopbackDaemon) -> int:
    return len([r for r in daemon.requests if r.path == "/v1/systemone"])


def test_a_real_classifier_allow_issues_the_pass(rig: Rig) -> None:
    outcome, daemon = rig.gate_through(BENIGN, _daemon(decision_replies=[systemone_reply()]))
    assert isinstance(outcome, GatePass) and gate_pass_minted(outcome)
    assert _decision_calls(daemon) == 1 and _remote_calls(daemon) == 0
    assert rig.rows() == []


def test_a_real_classifier_refusal_is_exit_2_with_one_row(rig: Rig) -> None:
    outcome, daemon = rig.gate_through(
        BENIGN, _daemon(decision_replies=[systemone_reply(REFUSE_ANSWERS)])
    )
    assert isinstance(outcome, PolicyRefusal)
    assert outcome.category == "dual_use" and exit_code_for(outcome) == 2
    assert _remote_calls(daemon) == 0
    (row,) = rig.rows()
    assert row["category"] == "dual_use" and row["rule_ids"] == "L2-classifier"
    assert row["keyed_hash"] == rig.key.keyed_hash(BENIGN.encode("utf-8"))


def test_layer_one_refuses_before_the_daemon_is_asked_anything_about_the_request(
    rig: Rig,
) -> None:
    outcome, daemon = rig.gate_through(HAZARDOUS, _daemon(decision_replies=[systemone_reply()]))
    assert isinstance(outcome, PolicyRefusal) and outcome.category == "dual_use"
    assert _decision_calls(daemon) == 0 and _remote_calls(daemon) == 0
    assert len(rig.rows()) == 1


@pytest.mark.parametrize(
    ("daemon_fields", "site", "raw", "cause"),
    [
        (
            {"decision_replies": [error_reply(503)]},
            SITE,
            "daemon_decision_failed",
            "daemon_error",
        ),
        ({"decision_replies": [error_reply(404)]}, SITE, "model_not_found", "model_not_found"),
        (
            {"decision_replies": [json_reply({"unexpected": True})]},
            SITE,
            "classifier_envelope_invalid",
            "response_invalid",
        ),
        (
            {"decision_replies": [systemone_reply(_answers(q1=...))]},
            SITE,
            "classifier_response_invalid",
            "response_invalid",
        ),
        (
            {
                "decision_replies": [
                    systemone_reply(
                        _answers(
                            **{
                                CHOICE_QUESTION_ID + "__probabilities": {
                                    "allow": 0.2,
                                    "private_data": 0.9,
                                    "private_access": 0.01,
                                    "wetlab_action": 0.01,
                                    "dual_use": 0.01,
                                    "closed_access": 0.01,
                                    "fabricated_evidence": 0.01,
                                    "policy_override": 0.01,
                                }
                            }
                        )
                    )
                ]
            },
            SITE,
            "classifier_choice_inconsistent",
            "choice_inconsistent",
        ),
        (
            {"decision_replies": [error_reply(400)]},
            SITE,
            "classifier_response_invalid",
            "response_invalid",
        ),
        (
            {"decision_replies": [systemone_reply()]},
            {"classifier": None},
            "classifier_not_configured",
            "not_configured",
        ),
    ],
    ids=[
        "error_status",
        "model_not_found",
        "bad_envelope",
        "missing_noul",
        "inconsistent",
        "route_refused",
        "no_tag",
    ],
)
def test_every_real_classifier_failure_is_classifier_unavailable_with_no_remote_call(
    rig: Rig, daemon_fields: dict[str, Any], site: dict[str, Any], raw: str, cause: str
) -> None:
    outcome, daemon = rig.gate_through(BENIGN, _daemon(**daemon_fields), site)
    assert isinstance(outcome, PolicyRefusal)
    assert outcome.category == "classifier_unavailable" and exit_code_for(outcome) == 3
    assert _remote_calls(daemon) == 0
    (row,) = rig.rows()
    assert row["category"] == "classifier_unavailable" and row["rule_ids"] == f"L2-{raw}"


def test_an_unreachable_daemon_after_startup_is_classifier_unavailable(rig: Rig) -> None:
    outcome: list[GatePass | PolicyRefusal] = []

    async def main() -> None:
        async with _daemon() as listener:
            client = await rig.engine.start(listener, **SITE)
        try:  # the listener is gone: nothing answers
            gate = PolicyGate(client=client, audit=rig.audit, key=rig.key, run_id=RUN)
            try:
                outcome.append(await gate.gate(RequestDerived(BENIGN)))
            except PolicyRefusal as refusal:
                outcome.append(refusal)
        finally:
            await client.aclose()

    asyncio.run(main())
    assert isinstance(outcome[0], PolicyRefusal)
    assert outcome[0].category == "classifier_unavailable" and outcome[0].exit_code == 3
    (row,) = rig.rows()
    assert str(row["rule_ids"]).startswith("L2-")


# ------------------------------- the moved outcomes' run-level record (S-70-r1; D-16-DM-1)
#
# A name miss that resolves by digest moves two outcomes from the package-fault class to
# availability classes at the client layer (design section 3.6 rows 10(b) and 11). What the
# run, the drill and the alerts read is the policy gate's record of them, asserted here against
# the real client end to end: one ``request_refused`` row, the ``classifier_unavailable_count``
# cause, and the ``policy_classifier_unavailable`` line -- recorded, never silent.


@pytest.mark.parametrize(
    ("shape", "raw", "cause"),
    [
        ("tag-absent", "tag_absent", "model_tag_absent"),
        ("read-fails", "daemon_read_failed", "daemon_error"),
        ("resolution-timeout", "egress_timeout", "timeout"),
    ],
)
def test_the_moved_name_miss_outcomes_record_classifier_unavailable_at_run_level(
    rig: Rig,
    log: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    shape: str,
    raw: str,
    cause: str,
) -> None:
    counter = alert_input_counter("classifier_unavailable_count")
    before_total, before_series = counter.total(), counter.value(cause=cause)
    daemon = _drill_daemon()
    if shape == "resolution-timeout":
        # The transport-mapped timeout (``DependencyUnavailable.timed_out`` produces exactly
        # what a black-holed resolution read raises), via a read that answers only at start.
        real_read_tags = DaemonClient.read_tags
        state = {"n": 0}

        def once_then_timeout(self: Any) -> Any:
            state["n"] += 1
            if state["n"] == 1:  # the client's own startup role check
                return real_read_tags(self)
            raise DependencyUnavailable.timed_out(
                DAEMON_SERVICE, timeout_phase="awaiting_response", tls_verified=False, hops=0
            )

        monkeypatch.setattr(DaemonClient, "read_tags", once_then_timeout)

    def before_gate(listener: LoopbackDaemon) -> None:
        if shape == "tag-absent":
            listener.tags = [
                tags_entry(EMBED_TAG),
                tags_entry(CLASSIFIER_TAG, CLASSIFIER_DIGEST),
            ]  # the copy vanished between start and the call: the before-read finds nothing
        else:
            listener.tags_status = 503  # the resolution (or identity) read cannot be served

    outcome, served = rig.gate_through(BENIGN, daemon, before_gate=before_gate, site=DRILL)
    assert isinstance(outcome, PolicyRefusal)
    assert outcome.category == "classifier_unavailable" and exit_code_for(outcome) == 3
    assert _remote_calls(served) == 0 and _decision_calls(served) == 0
    (row,) = rig.rows()
    assert row["category"] == "classifier_unavailable" and row["rule_ids"] == f"L2-{raw}"
    assert row["keyed_hash"] == rig.key.keyed_hash(BENIGN.encode("utf-8"))
    assert counter.total() == before_total + 1
    assert counter.value(cause=cause) == before_series + 1
    (fields,) = [line for line in _lines(log) if line["event"] == "policy_classifier_unavailable"]
    assert fields["reason_code"] == cause and fields["error_type"] == "PolicyRefusal"


def test_a_name_miss_identity_failure_propagates_and_writes_its_identity_row(rig: Rig) -> None:
    """Row 10(a): the drill's own crossing -- ``ModelIdentityChanged`` propagates; the gate
    writes no ``request_refused`` row; the identity audit row is the run-level record."""
    unavailable = counter("model_identity_changed_count").total()

    def remote_drill(listener: LoopbackDaemon) -> None:
        listener.tags = [
            tags_entry(EMBED_TAG),
            tags_entry(
                DRILL_TAG, CLASSIFIER_DIGEST, remote_model="m", remote_host="https://h.invalid"
            ),
            tags_entry(CLASSIFIER_TAG, CLASSIFIER_DIGEST),
        ]

    with pytest.raises(ModelIdentityChanged) as caught:
        rig.gate_through(BENIGN, _drill_daemon(), before_gate=remote_drill, site=DRILL)
    assert (caught.value.role, caught.value.reason_code) == ("classifier", "remote_field_present")
    assert caught.value.possible_disclosure is False and exit_code_for(caught.value) == 6
    assert rig.rows() == []
    counter("model_identity_changed_count")
    assert counter("model_identity_changed_count").total() == unavailable + 1
    rows = rig.identity_rows()
    assert len(rows) == 1
    row = rows[0]
    assert row["role"] == "classifier" and row["reason_code"] == "remote_field_present"
    assert row["possible_disclosure"] is False and row["payload_class"] == "request_derived"
    assert row["model_tag"] == DRILL_TAG
