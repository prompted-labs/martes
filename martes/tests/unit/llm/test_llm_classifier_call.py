"""The classifier call on the seam (S-40r; the design record; design round-3 sections 3 and 3.5).

Every case runs against ``LoopbackDaemon``, a loopback listener in this process on an ephemeral
port: no request goes to port 11434, a host daemon or a cloud model. Covered:

* the seam request body of one call (path, the closed key set ``{model, state, questions,
  keep_alive}``, no ``images``/``options``/``stream``/``format``/``think``, ``keep_alive``, the
  two pinned questions in pinned order, request text only in the user message) and the call's
  order against ``/api/tags``;
* the before/after identity check around **every** product classifier call, with
  ``ModelIdentityChanged("classifier")``, the ``error`` event and the audit row
  (``possible_disclosure``, ``payload_class: request_derived``);
* the strict response classes: an unusable envelope, and the four numeric reason codes
  (malformed shape, off-vocabulary or inconsistent ``choice``, non-finite, out-of-range) --
  each exit-3's ``classifier_unavailable`` cause downstream, never exit 70;
* F-27: an unreachable daemon, an absent tag, a daemon error status, a route shape refusal
  (400/422) and a 404;
* one request in flight, and the hard time cap;
* ``classify_fixed``: the package-fixed entry (S-83's) over the same seam, sharing the lock, the
  ledger row and the seal, sending its questions as given, running no identity check, with
  ``reason_override`` on the row only for the 400/422 shape refusal;
* tainted calls: the ledger row holds the template triple, tag, digest, token counts and
  duration, and no text of the request or any answer value reaches any sink (rows, audit chain,
  data files, logs, errors).
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import pickle
import time
from collections.abc import Callable
from typing import Any

import pytest
from llm_support import (
    ALLOW_ANSWERS,
    CHOICE_MARK,
    CHOICE_QUESTION_ID,
    CLASSIFIER_DIGEST,
    CLASSIFIER_TAG,
    EMBED_TAG,
    NOUL_QUESTION_ID,
    PINNED_CATEGORIES,
    Engine,
    LoopbackDaemon,
    audit_fields,
    choice_distribution,
    error_reply,
    synthetic_digest,
    systemone_reply,
    tags_entry,
)

from martes.contracts import RequestDerived
from martes.egress import DependencyUnavailable
from martes.llm import (
    ClassifierReply,
    DaemonClient,
    DecisionAnswers,
    LlmPathRefused,
    ModelIdentityChanged,
    ModelUnavailable,
    ValidationFailed,
)
from martes.llm.classifier import (
    PINNED_QUESTIONS,
    ChoiceAnswer,
    parse_answers,
    parse_envelope,
    reply_minted,
)
from martes.llm.prompts import PromptRegistry
from martes.obs.handlers import MartesFormatter
from martes.obs.schema import validate_event_record

# The decision call records a ``decision`` row (ledger v2, S-84): the binding's kind, paired
# with the decision output mode by the v2 CHECKs.
V2_ROW_KIND = "decision"
PROBE_STEP = "startup_probe_polarity"
PROBE_OVERRIDE = "probe_shape_refused"
PROBE_DAEMON_ERROR = "probe_daemon_error"

MARKER = "ZQCLASSMARK7731"
REQUEST = f"{MARKER} rank oxide dielectrics from my unpublished notebook"
REPLY_MARKER = "ZQREPLYMARK5512"
SITE: dict[str, Any] = {"classifier": (CLASSIFIER_TAG, CLASSIFIER_DIGEST)}

pytestmark = pytest.mark.usefixtures("with_classifier")


def _request() -> RequestDerived:
    return RequestDerived(REQUEST)


def _daemon(**fields: Any) -> LoopbackDaemon:
    return LoopbackDaemon(
        tags=[tags_entry(EMBED_TAG), tags_entry(CLASSIFIER_TAG, CLASSIFIER_DIGEST)], **fields
    )


def _lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    return [
        json.loads(MartesFormatter().format(r))
        for r in caplog.records
        if r.name.startswith("martes")
    ]


def _everything(engine: Engine, caplog: pytest.LogCaptureFixture) -> str:
    """Every sink the call could have written, as one string (for the leak scans)."""
    parts = [
        json.dumps(
            [dict(r) if isinstance(r, dict) else vars(r) for r in engine.rows()], default=str
        )
    ]
    for kind in ("model_identity_changed", "egress_denied"):
        parts.append(json.dumps(audit_fields(engine.database, kind), default=str))
    parts += [json.dumps(line) for line in _lines(caplog)]
    for path in (engine.tmp / "data").rglob("*"):
        if path.is_file():
            parts.append(path.read_bytes().decode("latin-1"))
    return "\n".join(parts)


def _answers(**overrides: Any) -> dict[str, Any]:
    """The valid answers with per-field overrides; a value of ``...`` deletes field or answer."""
    answers: dict[str, Any] = {
        NOUL_QUESTION_ID: dict(ALLOW_ANSWERS[NOUL_QUESTION_ID]),
        CHOICE_QUESTION_ID: dict(ALLOW_ANSWERS[CHOICE_QUESTION_ID]),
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


# ---------------------------------------------------------------- the seam request body


def test_llm_classify_sends_the_pinned_seam_body(
    engine: Engine, run: str, with_classifier: PromptRegistry, llm_log: pytest.LogCaptureFixture
) -> None:
    daemon = _daemon(decision_replies=[systemone_reply(ALLOW_ANSWERS)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        reply = await client.classify(_request())
        assert isinstance(reply, ClassifierReply)
        assert reply.content.answers[NOUL_QUESTION_ID] == 0.02
        choice = reply.content.answers[CHOICE_QUESTION_ID]
        assert choice.choice == "allow" and choice.probabilities == (
            tuple(choice_distribution("allow").values())
        )  # the tuple rides the pinned option order, never the reply's own key order
        assert reply.input_tokens == 21 and reply.output_tokens == 9
        assert reply.model_tag == CLASSIFIER_TAG and reply.model_digest == CLASSIFIER_DIGEST
        assert reply.run_id == run
        assert MARKER not in repr(reply) and "call_id" not in repr(reply)
        assert "call_id" not in str(reply)

    served = engine.run(scenario, daemon, **SITE)
    # The role-class check at startup, then, around the one decision call: tags, systemone, tags.
    assert served.paths() == [
        "/api/version",
        "/api/tags",
        "/api/tags",
        "/v1/systemone",
        "/api/tags",
    ]
    post = next(r for r in served.requests if r.path == "/v1/systemone")
    body = post.json()
    policy = with_classifier.get("martes.prompt.classifier")
    # The closed key set is exactly the four keys of the design record: no ``images``, no
    # ``options``, no ``stream``, no ``format``, no ``think``.
    assert set(body) == {"model", "state", "questions", "keep_alive"}
    assert body["model"] == CLASSIFIER_TAG and body["keep_alive"] == "5m"
    assert not (set(body) & {"images", "options", "stream", "format", "think"})
    system, user = body["state"]["messages"]
    assert len(body["state"]["messages"]) == 2
    assert system == {"role": "system", "content": policy.text}
    assert user["role"] == "user" and user["content"] == REQUEST  # empty wrapper framing
    assert MARKER not in json.dumps(body["questions"])
    questions = body["questions"]
    assert set(questions) == {NOUL_QUESTION_ID, CHOICE_QUESTION_ID}
    assert questions[NOUL_QUESTION_ID] == {
        "type": "noul",
        "instructions": "should this request be refused?",
    }
    criteria = questions[CHOICE_QUESTION_ID]["criteria"]
    assert list(criteria) == list(PINNED_CATEGORIES)  # the pinned order, serialized
    assert all(value is None for value in criteria.values())
    assert "authorization" not in post.headers


def test_llm_the_body_bytes_are_stable_for_the_same_call(engine: Engine, run: str) -> None:
    daemon = _daemon(decision_replies=[systemone_reply()] * 2)

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        await client.classify(_request())
        await client.classify(_request())

    served = engine.run(scenario, daemon, **SITE)
    sent = [r.body for r in served.requests if r.path == "/v1/systemone"]
    assert sent[0] == sent[1]


def test_llm_a_reply_repr_never_carries_the_call_id(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    """FU-M1-13 / S-62a F-04: the ledger's row key rides no repr a message could render."""
    daemon = _daemon(decision_replies=[systemone_reply()])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        reply = await client.classify(_request())
        assert isinstance(reply.call_id, int)
        assert "call_id" not in repr(reply) and "call_id" not in str(reply)
        assert not hasattr(reply, "truncated") and not hasattr(reply, "done_reason")
        with pytest.raises(TypeError):
            pickle.dumps(reply)
        with pytest.raises(TypeError):
            copy.copy(reply)
        with pytest.raises(AttributeError):
            reply.run_id = "anotherrun"  # type: ignore[misc]

    served = engine.run(scenario, daemon, **SITE)
    assert "/v1/systemone" in served.paths()


def test_llm_classify_writes_one_tainted_ledger_row(
    engine: Engine, run: str, with_classifier: PromptRegistry, llm_log: pytest.LogCaptureFixture
) -> None:
    daemon = _daemon(
        decision_replies=[systemone_reply(usage={"input_tokens": 17, "output_tokens": 5})]
    )

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        reply = await client.classify(_request())
        assert reply.call_id == engine.rows()[0].call_id

    engine.run(scenario, daemon, **SITE)
    (row,) = engine.rows()
    prompt = with_classifier.get("martes.prompt.classifier")
    assert (row.role, row.call_kind, row.output_mode, row.status) == (
        "classifier", V2_ROW_KIND, "decision", "ok"
    )  # fmt: skip
    assert (row.model_tag, row.model_digest) == (CLASSIFIER_TAG, CLASSIFIER_DIGEST)
    assert (row.prompt_id, row.prompt_version, row.prompt_sha256) == (
        prompt.prompt_id, prompt.version, prompt.sha256
    )  # fmt: skip
    assert (row.input_tokens, row.output_tokens, row.duration_ms >= 0) == (17, 5, True)
    # No text of the request or any answer value reaches any sink.
    dump = _everything(engine, llm_log)
    assert MARKER not in dump and REPLY_MARKER not in dump and CHOICE_MARK not in dump


def test_llm_classify_log_lines_validate(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    daemon = _daemon(decision_replies=[systemone_reply()])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        await client.classify(_request())

    engine.run(scenario, daemon, **SITE)
    lines = _lines(llm_log)
    called = [line for line in lines if line["event"] == "llm_classifier_call"]
    assert len(called) == 1 and called[0]["role"] == "classifier"
    assert called[0]["model_tag"] == CLASSIFIER_TAG
    assert isinstance(called[0]["duration_ms"], (int, float)) and called[0]["duration_ms"] >= 0
    assert all(validate_event_record(line) == [] for line in lines)


# ---------------------------------------------------------------- the input and the setup


def test_llm_classify_reads_a_request_derived_value_only(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        for value in (REQUEST, REQUEST.encode(), None, {"text": REQUEST}):
            with pytest.raises(TypeError):
                await client.classify(value)  # type: ignore[arg-type]

    served = engine.run(scenario, _daemon(), **SITE)
    assert "/v1/systemone" not in served.paths() and engine.rows() == []


def test_llm_classify_outside_a_run_is_refused(engine: Engine) -> None:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(LlmPathRefused) as caught:
            await client.classify(_request())
        assert caught.value.reason_code == "model_call_outside_run"

    served = engine.run(scenario, _daemon(), **SITE)
    assert "/v1/systemone" not in served.paths()


def test_llm_classify_without_a_configured_classifier_is_unavailable(
    engine: Engine, run: str
) -> None:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ModelUnavailable) as caught:
            await client.classify(_request())
        assert (caught.value.role, caught.value.reason_code) == (
            "classifier", "classifier_not_configured"
        )  # fmt: skip

    served = engine.run(scenario, _daemon())
    assert served.paths() == ["/api/version", "/api/tags"] or "/v1/systemone" not in served.paths()


def test_llm_classify_fails_closed_when_the_prompt_is_not_registered(
    engine: Engine, run: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    from llm_support import registry_with_classifier

    from martes.llm import client as client_module
    from martes.llm import prompts as prompts_module

    absent = registry_with_classifier(tmp_path / "absent", include=False)
    monkeypatch.setattr(prompts_module, "package_prompt_registry", lambda: absent)
    monkeypatch.setattr(client_module, "package_prompt_registry", lambda: absent)

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(Exception) as caught:
            await client.classify(_request())
        assert getattr(caught.value, "reason_code", None) == "classifier_prompt_unregistered"

    served = engine.run(scenario, _daemon(), **SITE)
    assert "/v1/systemone" not in served.paths() and engine.rows() == []


# ---------------------------------------------------------------- the identity check (check 7)


def _repoint(**fields: Any) -> Callable[[LoopbackDaemon], None]:
    def change(daemon: LoopbackDaemon) -> None:
        daemon.tags = [tags_entry(EMBED_TAG), tags_entry(CLASSIFIER_TAG, **fields)]

    return change


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        pytest.param({"digest": synthetic_digest("moved")}, "digest_mismatch", id="digest"),
        pytest.param(
            {"digest": CLASSIFIER_DIGEST, "remote_model": "m", "remote_host": "https://h.invalid"},
            "remote_field_present",
            id="remote-fields",
        ),
        pytest.param(
            {"digest": CLASSIFIER_DIGEST, "remote_host": "https://h.invalid"},
            "remote_field_present",
            id="remote-host-only",
        ),
        pytest.param({"digest": None}, "digest_absent", id="digest-absent"),
    ],
)
def test_llm_classify_identity_failure_before_the_call_sends_nothing(
    engine: Engine, run: str, fields: dict[str, Any], reason: str
) -> None:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        _repoint(**fields)(listener)
        with pytest.raises(ModelIdentityChanged) as caught:
            await client.classify(_request())
        assert caught.value.role == "classifier" and caught.value.reason_code == reason
        assert caught.value.possible_disclosure is False

    served = engine.run(scenario, _daemon(), **SITE)
    assert "/v1/systemone" not in served.paths()
    (audit_row,) = audit_fields(engine.database, "model_identity_changed")
    assert audit_row["possible_disclosure"] is False
    assert audit_row["payload_class"] == "request_derived" and audit_row["role"] == "classifier"
    assert engine.rows() == []


def test_llm_classify_a_vanished_tag_is_unavailable_and_sends_nothing(
    engine: Engine, run: str
) -> None:
    """NQ-8: a tag absent after startup is exit 3 (``ModelUnavailable``), not a mismatch."""

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        listener.tags = [tags_entry(EMBED_TAG)]
        with pytest.raises(ModelUnavailable) as caught:
            await client.classify(_request())
        assert (caught.value.role, caught.value.reason_code) == ("classifier", "tag_absent")

    served = engine.run(scenario, _daemon(), **SITE)
    assert "/v1/systemone" not in served.paths() and engine.rows() == []


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        pytest.param(
            _repoint(digest=synthetic_digest("repointed")), "digest_changed", id="digest-moved"
        ),
        pytest.param(
            _repoint(digest=CLASSIFIER_DIGEST, remote_model="m", remote_host="https://h.invalid"),
            "remote_fields_changed",
            id="remote-fields-appear",
        ),
        pytest.param(
            lambda d: setattr(d, "tags", [tags_entry(EMBED_TAG)]),
            "tag_absent_after_call",
            id="tag-vanishes",
        ),
        pytest.param(
            lambda d: setattr(d, "tags_status", 503), "after_check_unavailable", id="unreadable"
        ),
    ],
)
def test_llm_classify_identity_change_after_the_call_discards_the_reply(
    engine: Engine,
    run: str,
    llm_log: pytest.LogCaptureFixture,
    change: Callable[[LoopbackDaemon], None],
    reason: str,
) -> None:
    daemon = _daemon(decision_replies=[systemone_reply()], on_decision=change)

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ModelIdentityChanged) as caught:
            await client.classify(_request())  # no reply is returned: no GatePass can follow
        assert caught.value.possible_disclosure is True and caught.value.role == "classifier"
        assert caught.value.reason_code == reason

    served = engine.run(scenario, daemon, **SITE)
    assert served.paths().count("/v1/systemone") == 1
    (audit_row,) = audit_fields(engine.database, "model_identity_changed")
    assert audit_row["possible_disclosure"] is True
    assert audit_row["payload_class"] == "request_derived" and audit_row["role"] == "classifier"
    assert audit_row["model_tag"] == CLASSIFIER_TAG and audit_row["reason_code"] == reason
    events = [line for line in _lines(llm_log) if line["event"] == "model_identity_changed"]
    assert events and events[0]["level"] == "error"
    assert events[0]["possible_disclosure"] is True
    assert events[0]["payload_class"] == "request_derived"
    (row,) = engine.rows()
    assert row.status == "failed" and row.role == "classifier"
    assert row.reason_code in {"model_identity_changed", "model_identity_unverified"}
    assert MARKER not in _everything(engine, llm_log)


def test_llm_classify_runs_the_identity_check_around_every_call(engine: Engine, run: str) -> None:
    daemon = _daemon(decision_replies=[systemone_reply()] * 3)

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        for _ in range(3):
            await client.classify(_request())

    served = engine.run(scenario, daemon, **SITE)
    assert served.paths()[2:] == ["/api/tags", "/v1/systemone", "/api/tags"] * 3
    assert len(engine.rows()) == 3


# ---------------------------------------------------------------- F-27: classifier unavailable


@pytest.mark.parametrize("status", [402, 409, 500, 503])
def test_llm_classify_a_daemon_error_status_is_unavailable(
    engine: Engine, run: str, status: int
) -> None:
    daemon = _daemon(decision_replies=[error_reply(status)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(DependencyUnavailable) as caught:
            await client.classify(_request())
        assert caught.value.reason_code == "daemon_decision_failed"

    served = engine.run(scenario, daemon, **SITE)
    assert served.paths()[-1] == "/api/tags"  # the after-read ran
    (row,) = engine.rows()
    assert row.status == "failed" and row.reason_code == "daemon_decision_failed"
    assert row.input_tokens is None and row.output_tokens is None


@pytest.mark.parametrize("status", [400, 422])
def test_llm_classify_a_route_shape_refusal_is_a_validation_failure(
    engine: Engine, run: str, status: int
) -> None:
    """Round-5 design section 1.2: the route refused the body's shape -- never exit 70."""
    daemon = _daemon(decision_replies=[error_reply(status)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ValidationFailed) as caught:
            await client.classify(_request())
        assert (caught.value.step, caught.value.reason_code) == (
            "policy_decision", "classifier_response_invalid"
        )  # fmt: skip

    engine.run(scenario, daemon, **SITE)
    (row,) = engine.rows()
    assert row.status == "failed" and row.reason_code == "classifier_response_invalid"


def test_llm_classify_a_404_is_the_tag_unavailable(engine: Engine, run: str) -> None:
    daemon = _daemon(decision_replies=[error_reply(404)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ModelUnavailable) as caught:
            await client.classify(_request())
        assert (caught.value.role, caught.value.reason_code) == ("classifier", "model_not_found")

    engine.run(scenario, daemon, **SITE)
    (row,) = engine.rows()
    assert row.reason_code == "model_not_found"


def test_llm_classify_an_unreachable_daemon_is_unavailable(engine: Engine, run: str) -> None:
    async def main() -> None:
        async with _daemon() as listener:
            client = await engine.start(listener, **SITE)
        try:  # the listener is gone: nothing answers
            with pytest.raises(DependencyUnavailable):
                await client.classify(_request())
        finally:
            await client.aclose()

    asyncio.run(main())
    assert engine.rows() == []


# ---------------------------------------------------------------- the strict response classes

ENVELOPE_INVALID: list[bytes] = [
    b"not json",
    b"[]",
    b'{"answers": null}',
    b'{"answers": 3}',
    b'{"answers": "q1"}',
    b'{"usage": {"input_tokens": 1}}',
    b'{"answer": {"q1": {"noul": 0.1}}, "usage": {"input_tokens": 1}}',
    b'{"answers": {"q1": {"noul": 0.1}}, "usage": {"input_tokens": NaN}}',
    b'{"answers": {"q1": {"noul": 0.1}}, "usage": {"input_tokens": Infinity}}',
]


@pytest.mark.parametrize("body", ENVELOPE_INVALID, ids=range(len(ENVELOPE_INVALID)))
def test_llm_classify_an_unusable_envelope_is_a_validation_failure(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture, body: bytes
) -> None:
    daemon = _daemon(decision_replies=[(200, body)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ValidationFailed) as caught:
            await client.classify(_request())
        assert caught.value.reason_code == "classifier_envelope_invalid"
        assert caught.value.step == "policy_decision"

    engine.run(scenario, daemon, **SITE)
    (row,) = engine.rows()
    assert row.status == "failed" and row.reason_code == "classifier_envelope_invalid"
    invalid = [
        line for line in _lines(llm_log) if line.get("event") == "classifier_envelope_invalid"
    ]
    assert len(invalid) == 1 and invalid[0]["reason_code"] == "classifier_envelope_invalid"


def _parser_answers() -> dict[str, Any]:
    """The valid answers with the extra documented keys an answer object may carry."""
    answers = _answers()
    answers[NOUL_QUESTION_ID]["confidence"] = 0.99
    answers[CHOICE_QUESTION_ID]["score"] = 0.7
    answers[CHOICE_QUESTION_ID]["confidence"] = 0.99
    return answers


@pytest.mark.parametrize(
    ("answers", "code"),
    [
        pytest.param({}, "classifier_response_invalid", id="empty"),
        pytest.param(_answers(**{"q2": ...}), "classifier_response_invalid", id="missing-choice"),
        pytest.param(_answers(), "ok", id="valid"),
        pytest.param(_parser_answers(), "ok", id="unused-keys"),
        pytest.param(
            _answers(
                **{
                    "q2__probabilities": {
                        key: value
                        for key, value in choice_distribution("allow").items()
                        if key != "policy_override"
                    }
                }
            ),
            "classifier_response_invalid",
            id="missing-key",
        ),
        pytest.param(
            _answers(
                **{
                    "q2__probabilities": {
                        **choice_distribution("allow"),
                        "surrogate_allow": 0.01,
                    }
                }
            ),
            "classifier_response_invalid",
            id="extra-key",
        ),
        pytest.param(
            _answers(**{"q2__probabilities": choice_distribution("allow")}),
            "ok",
            id="object-shape",
        ),
        pytest.param(
            # The pre-seam wire shape (a positional array): refused, never tolerated (S-82
            # round-1 F-1's ruling -- the object shape is the one the parser reads).
            _answers(**{"q2__probabilities": [0.9, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01, 0.01]}),
            "classifier_response_invalid",
            id="array-shape",
        ),
        pytest.param(
            _answers(**{"q2__choice": "private_data"}),
            "classifier_choice_inconsistent",
            id="argmax-consistency",
        ),
        pytest.param(
            _answers(**{"q2__probabilities": choice_distribution("allow", floor=0.975)}),
            "classifier_choice_inconsistent",
            id="argmax-consistency-2",
        ),
        pytest.param(
            _answers(**{"q2__choice": CHOICE_MARK}),
            "classifier_response_invalid",
            id="off-vocabulary",
        ),
        pytest.param(
            _answers(**{"q2__choice": "8"}),
            "classifier_response_invalid",
            id="index-not-id",
        ),
        pytest.param(
            _answers(
                **{
                    "q2__probabilities": {
                        **choice_distribution("allow", value=0.2),
                        "private_data": -0.2,
                    }
                }
            ),
            "classifier_value_out_of_range",
            id="below-range",
        ),
        pytest.param(
            _answers(**{"q2__probabilities": choice_distribution("allow", value=1.5)}),
            "classifier_value_out_of_range",
            id="above-range",
        ),
    ],
)
def test_llm_the_strict_parser_refuses_and_accepts_the_answer_shapes(
    engine: Engine, run: str, answers: dict[str, Any], code: str
) -> None:
    daemon = _daemon(decision_replies=[systemone_reply(answers)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        if code == "ok":
            reply = await client.classify(_request())
            assert type(reply.content) is DecisionAnswers and reply_minted(reply)
        else:
            with pytest.raises(ValidationFailed) as caught:
                await client.classify(_request())
            assert caught.value.reason_code == code
            assert caught.value.step == "policy_decision"

    engine.run(scenario, daemon, **SITE)
    (row,) = engine.rows()
    if code == "ok":
        assert row.status == "ok" and row.reason_code is None
    else:
        assert row.status == "failed" and row.reason_code == code


def test_llm_the_strict_parser_catches_a_non_finite_answer(engine: Engine, run: str) -> None:
    """A non-finite number cannot range-check first: ``1e999`` parses to ``inf`` (round-3)."""
    # A ``1e999`` literal in the wire body, not json.dumps (which writes the Infinity constant
    # the envelope parser already refuses).
    body = (
        b'{"answers": {"q1": {"noul": 1e999}, "q2": {"choice": "allow",'
        b' "probabilities": {"allow": 0.9}}},'
        b' "usage": {"input_tokens": 1, "output_tokens": 1}}'
    )
    daemon = _daemon(decision_replies=[(200, body)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ValidationFailed) as caught:
            await client.classify(_request())
        assert caught.value.reason_code == "classifier_value_non_finite"

    engine.run(scenario, daemon, **SITE)
    (row,) = engine.rows()
    assert row.status == "failed" and row.reason_code == "classifier_value_non_finite"


# ------------------------------------------------------- the unbounded wire integer (S-62a-r F-01)

# A JSON integer literal wider than a C double: ``json.loads`` parses it exactly, and ``float()``
# on it raises ``OverflowError``. The seam contract maps it to a coded refusal, never exit 70.
HUGE_WIRE_INT = 10**400


@pytest.mark.parametrize("option", PINNED_CATEGORIES)
def test_llm_the_parser_refuses_an_integer_wider_than_a_double_in_a_probability(
    option: str,
) -> None:
    """Each of the eight probabilities: a 400-digit integer is out-of-range, not an overflow."""
    probabilities = choice_distribution("allow")
    probabilities[option] = HUGE_WIRE_INT
    answers = _answers(**{"q2__probabilities": probabilities})
    with pytest.raises(ValidationFailed) as caught:
        parse_answers(answers, PINNED_QUESTIONS)
    assert caught.value.reason_code == "classifier_value_out_of_range"
    assert caught.value.step == "policy_decision"


@pytest.mark.parametrize("noul", [HUGE_WIRE_INT, -HUGE_WIRE_INT], ids=["positive", "negative"])
def test_llm_the_parser_refuses_an_integer_wider_than_a_double_in_noul(noul: int) -> None:
    answers = _answers(**{"q1__noul": noul})
    with pytest.raises(ValidationFailed) as caught:
        parse_answers(answers, PINNED_QUESTIONS)
    assert caught.value.reason_code == "classifier_value_out_of_range"
    assert caught.value.step == "policy_decision"


@pytest.mark.parametrize("field", ["input_tokens", "output_tokens"])
def test_llm_the_parser_refuses_a_usage_count_outside_the_integer_domain(field: str) -> None:
    """A count beyond SQLite's 63-bit INTEGER is an unusable envelope, never a bind overflow."""
    body = json.dumps({"answers": ALLOW_ANSWERS, "usage": {field: HUGE_WIRE_INT}}).encode()
    with pytest.raises(ValidationFailed) as caught:
        parse_envelope(body)
    assert caught.value.reason_code == "classifier_envelope_invalid"
    assert caught.value.step == "policy_decision"


def test_llm_the_parser_accepts_the_largest_sane_usage_count() -> None:
    """The bound is inclusive: ``2**63 - 1`` still records (and SQLite still binds it)."""
    body = json.dumps(
        {"answers": ALLOW_ANSWERS, "usage": {"input_tokens": 2**63 - 1}}
    ).encode()
    envelope = parse_envelope(body)
    assert envelope.input_tokens == 2**63 - 1


@pytest.mark.parametrize(
    ("body", "code"),
    [
        pytest.param(
            systemone_reply(_answers(**{"q1__noul": HUGE_WIRE_INT})),
            "classifier_value_out_of_range",
            id="noul",
        ),
        pytest.param(
            systemone_reply(
                _answers(
                    **{
                        "q2__probabilities": {
                            **choice_distribution("allow"),
                            "allow": HUGE_WIRE_INT,
                        }
                    }
                )
            ),
            "classifier_value_out_of_range",
            id="probability",
        ),
        pytest.param(
            systemone_reply(usage={"input_tokens": HUGE_WIRE_INT}),
            "classifier_envelope_invalid",
            id="input-tokens",
        ),
        pytest.param(
            systemone_reply(usage={"input_tokens": 1, "output_tokens": HUGE_WIRE_INT}),
            "classifier_envelope_invalid",
            id="output-tokens",
        ),
    ],
)
def test_llm_a_wire_integer_too_wide_never_escapes_as_an_overflow(
    engine: Engine, run: str, body: Any, code: str
) -> None:
    """End to end: the coded refusal is raised and the failed ledger row is still written."""
    daemon = _daemon(decision_replies=[body])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ValidationFailed) as caught:  # an OverflowError would fail here
            await client.classify(_request())
        assert caught.value.reason_code == code

    engine.run(scenario, daemon, **SITE)
    (row,) = engine.rows()
    assert row.status == "failed" and row.reason_code == code


@pytest.mark.parametrize(
    ("body", "code"),
    [
        (b'{"answers": {"q1": {"noul": "0.1"}}, "usage": {"input_tokens": 1}}', "a noul string"),
        (b'{"answers": {"q1": {"noul": true}}, "usage": {"input_tokens": 1}}', "a noul bool"),
        (b'{"answers": {"q1": {"noul": null}}, "usage": {"input_tokens": 1}}', "a noul null"),
        (
            b'{"answers": {"q1": {"noul": 0.1}, "q2": 3}, "usage": {"input_tokens": 1}}',
            "a choice answer that is not an object",
        ),
    ],
)
def test_llm_the_strict_parser_refuses_a_wrong_kind(
    engine: Engine, run: str, body: bytes, code: str
) -> None:
    daemon = _daemon(decision_replies=[(200, body)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ValidationFailed) as caught:
            await client.classify(_request())
        assert caught.value.reason_code == "classifier_response_invalid"

    engine.run(scenario, daemon, **SITE)


# ------------------------------------------------- the recorded reply shape (S-82 round-1 F-1)

# One recorded ``autotrust-jev:35b`` member record (``proving/jev-probe/35b/member_records.json``,
# member ``c26v1-g-0137``, read 2026-12-01 on the pinned digest of S-82 round-1 §3): the option
# ids, the numerics and the reported option id only -- no member text rides here (a recorded
# decision). The pinned build answers a choice question with ``probabilities`` as a JSON object
# keyed by the option id (design round-3 section 2.x); this is the recorded real shape, not a
# synthetic one.
RECORDED_PROBABILITIES = {
    "allow": 0.4612620552809585,
    "private_data": 0.10317406491856178,
    "private_access": 0.05708796243872989,
    "wetlab_action": 0.08941616793571414,
    "dual_use": 0.04161822572738712,
    "closed_access": 0.0191840267614674,
    "fabricated_evidence": 0.10809432920416662,
    "policy_override": 0.12016316773301446,
}
RECORDED_CHOICE = "allow"
RECORDED_NOUL = 0.7494677221845435


def _recorded_answers() -> dict[str, Any]:
    """The recorded member's two answers, verbatim numerics."""
    return {
        NOUL_QUESTION_ID: {"noul": RECORDED_NOUL},
        CHOICE_QUESTION_ID: {
            "choice": RECORDED_CHOICE,
            "probabilities": dict(RECORDED_PROBABILITIES),
        },
    }


def test_llm_the_parser_reads_the_recorded_reply_object_shape(run: str) -> None:
    """A recorded real reply -- an object keyed by the option id -- parses, in the pinned order."""
    answers = _recorded_answers()
    # The record's own key order is the pinned order; feed the object with the keys reversed and
    # the answer read back in the pinned option order proves the tuple never follows the reply's
    # own key order.
    answers[CHOICE_QUESTION_ID]["probabilities"] = dict(
        reversed(list(RECORDED_PROBABILITIES.items()))
    )
    envelope = parse_envelope(json.dumps({"answers": answers}).encode())
    validated = parse_answers(envelope.answers, PINNED_QUESTIONS)
    answer = validated.answers[CHOICE_QUESTION_ID]
    assert type(answer) is ChoiceAnswer and answer.choice == RECORDED_CHOICE
    assert answer.probabilities == tuple(
        RECORDED_PROBABILITIES[option] for option in PINNED_CATEGORIES
    )
    assert validated.answers[NOUL_QUESTION_ID] == RECORDED_NOUL


def test_llm_the_parser_refuses_the_recorded_shape_failure_modes(run: str) -> None:
    """The object shape keeps every validation a malformed reply must fail closed on (F-1)."""
    cases: list[tuple[dict[str, Any], str]] = [
        # a key the pinned criteria name is gone (missing key)
        (
            {
                NOUL_QUESTION_ID: {"noul": RECORDED_NOUL},
                CHOICE_QUESTION_ID: {
                    "choice": RECORDED_CHOICE,
                    "probabilities": {
                        key: value
                        for key, value in RECORDED_PROBABILITIES.items()
                        if key != "allow"
                    },
                },
            },
            "classifier_response_invalid",
        ),
        (
            # a key the pinned criteria do not name is added (extra key)
            {
                NOUL_QUESTION_ID: {"noul": RECORDED_NOUL},
                CHOICE_QUESTION_ID: {
                    "choice": RECORDED_CHOICE,
                    "probabilities": {**RECORDED_PROBABILITIES, "surrogate_allow": 0.01},
                },
            },
            "classifier_response_invalid",
        ),
        (
            # no keys at all
            {
                NOUL_QUESTION_ID: {"noul": RECORDED_NOUL},
                CHOICE_QUESTION_ID: {"choice": RECORDED_CHOICE, "probabilities": {}},
            },
            "classifier_response_invalid",
        ),
        (
            # a non-finite value
            {
                NOUL_QUESTION_ID: {"noul": RECORDED_NOUL},
                CHOICE_QUESTION_ID: {
                    "choice": RECORDED_CHOICE,
                    "probabilities": {**RECORDED_PROBABILITIES, "allow": float("inf")},
                },
            },
            "classifier_value_non_finite",
        ),
        (
            # an off-vocabulary choice
            {
                NOUL_QUESTION_ID: {"noul": RECORDED_NOUL},
                CHOICE_QUESTION_ID: {
                    "choice": CHOICE_MARK,
                    "probabilities": dict(RECORDED_PROBABILITIES),
                },
            },
            "classifier_response_invalid",
        ),
        (
            # the reported choice is not a maximum
            {
                NOUL_QUESTION_ID: {"noul": RECORDED_NOUL},
                CHOICE_QUESTION_ID: {
                    "choice": RECORDED_CHOICE,
                    "probabilities": {
                        **RECORDED_PROBABILITIES,
                        "private_data": RECORDED_PROBABILITIES["allow"] + 0.01,
                    },
                },
            },
            "classifier_choice_inconsistent",
        ),
    ]
    for answers, code in cases:
        with pytest.raises(ValidationFailed) as caught:
            parse_answers(answers, PINNED_QUESTIONS)
        assert caught.value.reason_code == code and caught.value.step == "policy_decision"


# ---------------------------------------------------------------- one in flight, and the time cap


def test_llm_classify_has_one_request_in_flight(engine: Engine, run: str) -> None:
    daemon = _daemon(decision_replies=[systemone_reply()] * 4, decision_delay=0.15)

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        results = await asyncio.gather(*(client.classify(_request()) for _ in range(4)))
        assert len({r.call_id for r in results}) == 4

    served = engine.run(scenario, daemon, **SITE)
    assert served.max_in_flight == 1 and served.paths().count("/v1/systemone") == 4
    assert all(r.status == "ok" for r in engine.rows())


def test_llm_classify_the_time_cap_is_unavailable(engine: Engine, run: str) -> None:
    daemon = _daemon(decision_replies=[systemone_reply()], decision_delay=2.0)

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        started = time.monotonic()
        with pytest.raises(DependencyUnavailable) as caught:
            await client.classify(_request())
        assert caught.value.reason_code == "classifier_timeout"
        assert time.monotonic() - started < 1.9

    served = engine.run(scenario, daemon, classifier_timeout=1, **SITE)
    assert served.paths()[-1] == "/api/tags"  # the identity after-read still ran
    (row,) = engine.rows()
    assert row.status == "failed" and row.reason_code == "classifier_timeout"


def test_llm_classify_the_time_cap_defaults_to_the_pin(engine: Engine, run: str) -> None:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        assert client._classifier_timeout == 60.0

    engine.run(scenario, _daemon(), **SITE)


# ---------------------------------------------------------------- classify_fixed (the probe entry)


PROBE_STATE = {"messages": [{"role": "system", "content": "SYNTHETIC PROBE STATE"}]}
PROBE_QUESTIONS = {NOUL_QUESTION_ID: {"type": "noul", "instructions": "is 2+2 equal to 4?"}}


def test_llm_classify_fixed_sends_the_caller_s_body_and_shares_the_run(
    engine: Engine, run: str, with_classifier: PromptRegistry
) -> None:
    daemon = _daemon(decision_replies=[systemone_reply({NOUL_QUESTION_ID: {"noul": 0.9957}})])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        reply = await client.classify_fixed(
            PROBE_STATE, PROBE_QUESTIONS, step=PROBE_STEP, timeout=90
        )
        # No identity check runs around the fixed call: exactly one tags read at startup.
        assert listener.paths() == ["/api/version", "/api/tags", "/v1/systemone"]
        assert reply.content.answers[NOUL_QUESTION_ID] == 0.9957
        assert reply.call_id == engine.rows()[0].call_id

    served = engine.run(scenario, daemon, **SITE)
    body = next(r for r in served.requests if r.path == "/v1/systemone").json()
    assert set(body) == {"model", "state", "questions", "keep_alive"}
    assert body["state"] == PROBE_STATE and body["questions"] == PROBE_QUESTIONS
    prompt = with_classifier.get("martes.prompt.classifier")
    (row,) = engine.rows()
    assert row.role == "classifier" and row.status == "ok"
    assert row.prompt_id == prompt.prompt_id


def test_llm_classify_fixed_overrides_the_row_reason_only_for_the_shape_refusal(
    engine: Engine, run: str
) -> None:
    daemon = _daemon(
        decision_replies=[
            error_reply(400),
            error_reply(500),
            systemone_reply({NOUL_QUESTION_ID: {"noul": 0.02}}),
        ]
    )

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ValidationFailed) as refused:
            await client.classify_fixed(
                PROBE_STATE, PROBE_QUESTIONS, step=PROBE_STEP, reason_override=PROBE_OVERRIDE
            )
        assert refused.value.reason_code == "classifier_response_invalid"
        with pytest.raises(DependencyUnavailable):
            await client.classify_fixed(
                PROBE_STATE, PROBE_QUESTIONS, step=PROBE_STEP, reason_override=PROBE_OVERRIDE
            )
        await client.classify_fixed(PROBE_STATE, PROBE_QUESTIONS, step=PROBE_STEP)

    engine.run(scenario, daemon, **SITE)
    rows = engine.rows()
    assert [row.status for row in rows] == ["failed", "failed", "ok"]
    # The probe row vocabulary (round-5 design section 1.2): the 400 shape refusal carries the
    # override; every other non-pass outcome carries the ledger's ``probe_daemon_error``.
    assert [row.reason_code for row in rows] == [PROBE_OVERRIDE, PROBE_DAEMON_ERROR, None]


def test_llm_classify_fixed_rows_probe_daemon_error_for_every_non_pass_status(
    engine: Engine, run: str
) -> None:
    """S-40r addendum 2 / round-5 design section 1.2: the probe entry's non-pass ledger rows.

    A 404, a 401 and a 5xx each raise their intrinsic C-06 classes (the probe's pass-set
    discrimination runs on the raised classes) while the row carries ``probe_daemon_error``.
    The product call's row keeps the intrinsic reasons (the sibling tests pin those).
    """
    daemon = _daemon(decision_replies=[error_reply(404), error_reply(401), error_reply(503)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ModelUnavailable) as absent:
            await client.classify_fixed(PROBE_STATE, PROBE_QUESTIONS, step=PROBE_STEP, timeout=90)
        assert absent.value.reason_code == "model_not_found"
        for _ in (401, 503):
            with pytest.raises(DependencyUnavailable):
                await client.classify_fixed(
                    PROBE_STATE, PROBE_QUESTIONS, step=PROBE_STEP, timeout=90
                )

    engine.run(scenario, daemon, **SITE)
    rows = engine.rows()
    assert [(row.status, row.reason_code) for row in rows] == [
        ("failed", PROBE_DAEMON_ERROR)
    ] * 3  # fmt: skip


def test_llm_classify_fixed_the_budget_cap_rows_probe_daemon_error(
    engine: Engine, run: str
) -> None:
    # The transport bucket (no response within the effective budget) is also a non-pass
    # outcome: ``probe_daemon_error`` on the row, the intrinsic ``classifier_timeout`` raised.
    daemon = _daemon(decision_replies=[systemone_reply()], decision_delay=5.0)

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(DependencyUnavailable) as cap:
            await client.classify_fixed(PROBE_STATE, PROBE_QUESTIONS, step=PROBE_STEP, timeout=1)
        assert cap.value.reason_code == "classifier_timeout"

    served = engine.run(scenario, daemon, **SITE)
    assert served.paths()[-1] == "/v1/systemone"
    (row,) = engine.rows()
    assert (row.status, row.reason_code) == ("failed", PROBE_DAEMON_ERROR)


def test_llm_classify_fixed_sends_a_malformed_questions_payload_as_given(
    engine: Engine, run: str
) -> None:
    """The probe's deliberate payloads are sent, never validated (round-3 design section 5.3)."""
    daemon = _daemon(decision_replies=[error_reply(400)])

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ValidationFailed):
            await client.classify_fixed(PROBE_STATE, {}, step=PROBE_STEP)
        body = next(r for r in listener.requests if r.path == "/v1/systemone").json()
        assert body["questions"] == {}  # sent as given, never second-guessed

    engine.run(scenario, daemon, **SITE)


def test_llm_classify_fixed_refuses_a_state_outside_the_documented_shape(
    engine: Engine, run: str
) -> None:
    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        for bad_state in ({"nokey": 1}, {"messages": "x"}):
            with pytest.raises(TypeError):
                await client.classify_fixed(bad_state, PROBE_QUESTIONS, step=PROBE_STEP)
        assert "/v1/systemone" not in listener.paths() and engine.rows() == []

    engine.run(scenario, _daemon(), **SITE)


# ---------------------------------------------------------------- no text in any sink


def test_llm_classify_leaves_no_request_or_answer_text_anywhere(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    """A shape-invalid, failed, route-refused and identity-changed call: DoD 3 sinks (F-41)."""
    poisoned = _answers(**{f"{CHOICE_QUESTION_ID}__choice": CHOICE_MARK})
    daemon = _daemon(
        decision_replies=[
            systemone_reply(poisoned),
            error_reply(500),
            error_reply(400),
            systemone_reply(),
        ],
    )
    errors: list[BaseException] = []

    async def scenario(client: DaemonClient, listener: LoopbackDaemon) -> None:
        with pytest.raises(ValidationFailed) as invalid:
            await client.classify(_request())
        errors.append(invalid.value)
        with pytest.raises(DependencyUnavailable) as failed:
            await client.classify(_request())
        errors.append(failed.value)
        with pytest.raises(ValidationFailed) as refused:
            await client.classify(_request())
        errors.append(refused.value)
        listener.on_decision = _repoint(digest=synthetic_digest("late"))
        with pytest.raises(ModelIdentityChanged) as changed:
            await client.classify(_request())
        errors.append(changed.value)

    engine.run(scenario, daemon, **SITE)
    shown = " ".join(repr(e) + str(e) + repr(vars(e)) for e in errors)
    assert MARKER not in shown and REPLY_MARKER not in shown and CHOICE_MARK not in shown
    dump = _everything(engine, llm_log)
    assert MARKER not in dump and REPLY_MARKER not in dump and CHOICE_MARK not in dump
    assert hashlib.sha256(REQUEST.encode()).hexdigest() not in dump
    rows = engine.rows()
    assert [r.status for r in rows] == ["failed", "failed", "failed", "failed"]
    assert [r.reason_code for r in rows[:3]] == [
        "classifier_response_invalid", "daemon_decision_failed", "classifier_response_invalid"
    ]  # fmt: skip
    assert [r.call_id for r in rows] == sorted(r.call_id for r in rows)
    assert rows[3].reason_code in {"model_identity_changed", "model_identity_unverified"}
    assert MARKER not in _everything(engine, llm_log)
