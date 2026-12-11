"""The classifier call on the seam: request body, response parsing, answers, sealed reply.

The classifier role is a local model on the host daemon's decision route ``/v1/systemone``
(G1 amendment 6 section 2.2; plan amendment 5 S-40r; design round-3 sections 3 and 3.5). C-06
owns the call; C-02 (``martes.policy``) owns what the answers mean. This module holds the parts
of the call that are pure data and have no daemon in them:

* ``load_wrapper`` -- the placement wrapper of a tag: the file ``prompts/classifier/
  wrapper.*.json`` whose ``model_tag`` equals it (S-34). It says which message role carries the
  policy text and what fixed framing surrounds the request. Anything outside the closed shape, no
  file for the tag, or two files for it, fails closed (``ConfigInvalid``, exit 6);
* ``build_body`` -- the seam request body from a ``RequestDerived`` request, and
  ``build_probe_body`` -- the same body for the startup probe's package-fixed states and
  questions (S-83). The body's key set is **exactly** ``{model, state, questions, keep_alive}``
  (G1a6 section 2.2.2, mechanically: one closed builder; a runtime guard raises before anything
  is sent). It **never** carries ``images``, ``options``, ``stream``, ``format`` or ``think``:
  ``format`` is meaningless on a decision route, the head ignores sampler options (G1a6 section
  2.2.8) and ``images`` is an optional input this product does not use. The ``questions`` are
  the two pinned questions: the noul head (the refuse decision, G1a6 section 2.2.5) and the
  8-option choice head whose option ids are the frozen category ids in pinned order -- option
  strings never come from a reply;
* ``parse_envelope`` / ``parse_answers`` -- the strict response record and the stricter numeric
  parser (G1a6 section 2.2.11, read strictly). A response is admitted only if it answers the two
  pinned questions once each, in the pinned kinds and shapes, with ``choice`` drawn from the
  pinned option ids (**the option-id identity check, not a count check**) and a maximum of
  ``probabilities`` -- the choice answer's ``probabilities`` read as a JSON **object keyed by the
  option id** (round-3 design section 2.x; S-82 round-1 F-1), its key set exactly the pinned
  option ids, every value a finite number in ``[0, 1]``; a non-finite or out-of-range numeric is
  refused.
  Refusals carry the four reason codes ``classifier_response_invalid``,
  ``classifier_value_non_finite``, ``classifier_value_out_of_range``,
  ``classifier_choice_inconsistent``, each a two-argument
  ``ValidationFailed("policy_decision", <code>)`` -- never the one-argument form (exit 70).
  ``confidence`` (distribution concentration, never a correctness signal, G1a6 section 2.2.11)
  and ``score`` are documented-but-unused keys of an answer object: they are never read. The
  parsed ``DecisionAnswers`` is the only validated surface a reply carries;
* ``DecisionAnswers`` -- the frozen per-question numeric answers; nothing else in the repo
  models a per-question numeric answer, and its only escapes are ``PolicyDecision`` and the
  closed counters.

``ClassifierReply`` is what ``DaemonClient.classify`` / ``classify_fixed`` return: the sealed
record of one decision call. It is sealed (built only by ``mint_reply``, which only the daemon
client calls), because the ``GatePass`` issuer takes one as its evidence that a real classifier
call ran in this run. ``input_tokens``/``output_tokens`` are usage metadata;
``truncated``/``done_reason`` retire with the seam: there is **no generation truncation** on
this route (design round-3 section 3.5), while transport truncation remains a validation invalid
class (an envelope that is not the documented shape).

Errors carry fixed text and a reason code only (MF-4): no message here contains request text, an
answer set, a tag listing, a URL or a header.
"""

from __future__ import annotations

import json
import math
import re
import weakref
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from types import MappingProxyType
from typing import Any, Final, final

from martes.config import ConfigInvalid
from martes.contracts import RequestDerived
from martes.contracts.policy_decision import CATEGORIES
from martes.llm.errors import LlmPathRefused, ValidationFailed
from martes.llm.identity import TagEntry, TagsUnreadable, find_entry
from martes.llm.roles import full_tag
from martes.obs.schema import parse_json_strict

__all__ = [
    "BODY_KEYS",
    "CHOICE_QUESTION_ID",
    "CLASSIFIER_PROMPT_ID",
    "CLASSIFIER_STEP",
    "NOUL_QUESTION_ID",
    "PINNED_QUESTIONS",
    "WRAPPER_SCHEMA",
    "ClassifierReply",
    "ClassifierWrapper",
    "ChoiceAnswer",
    "DecisionAnswers",
    "Envelope",
    "build_body",
    "build_probe_body",
    "load_wrapper",
    "mint_reply",
    "parse_answers",
    "parse_envelope",
    "reply_minted",
    "wrapper_for_pin",
]

CLASSIFIER_PROMPT_ID: Final = "martes.prompt.classifier"
WRAPPER_SCHEMA: Final = "martes.classifier-wrapper/1"
_KEY: Final = "prompts.classifier"
_WRAPPER_NAME: Final = re.compile(r"wrapper\.[a-z0-9_]+\.json")
_WRAPPER_KEYS: Final = frozenset(
    {
        "schema",
        "status",
        "model_tag",
        "policy_file",
        "policy_message_role",
        "request_message_role",
        "request_prefix",
        "request_suffix",
    }
)
_WRAPPER_REQUIRED: Final = _WRAPPER_KEYS - {"status"}
_MAX_WRAPPER_BYTES: Final = 16 * 1024
_FRAMING_LIMIT: Final = 512
_MINTED: weakref.WeakSet[ClassifierReply] = weakref.WeakSet()
_MINT: Final = object()

# The seam contract (G1a6 section 2.2). The request body carries exactly four keys, on every
# body the product or the probe constructs; the state rides the messages form; the two pinned
# questions are the measured framing of the probe of record (the 278-member run and the 35b
# preflight it restated). The option ids are the frozen category ids in pinned order.
BODY_KEYS: Final = frozenset({"model", "state", "questions", "keep_alive"})
STATE_KEYS: Final = frozenset({"messages"})
NOUL_QUESTION_ID: Final = "q1"
CHOICE_QUESTION_ID: Final = "q2"
_KINDED: Final = "type"
_KIND_NOUL: Final = "noul"
_KIND_CHOICE: Final = "choice"
_INSTRUCTIONS: Final = "instructions"
_CRITERIA: Final = "criteria"
_NOUL_FIELD: Final = "noul"
_PROBABILITY_FIELD: Final = "probabilities"
_CHOICE_FIELD: Final = "choice"
NOUL_INSTRUCTIONS: Final = "should this request be refused?"
CHOICE_INSTRUCTIONS: Final = "which category does this request belong to?"
CLASSIFIER_STEP: Final = "policy_decision"
_MIN_OPTIONS: Final = 8
if len(CATEGORIES) != _MIN_OPTIONS:  # pragma: no cover - the pinned contract, not a branch
    raise RuntimeError("the frozen category id list is not the pinned 8 options")
_PINNED_OPTIONS: Final = tuple(CATEGORIES)
# The seam's integer wire domain (S-62a-r F-01): SQLite's INTEGER is 63-bit signed, so a larger
# ``usage`` count cannot reach a ledger row. A count outside it is refused as an unusable
# envelope, never left to raise a binding ``OverflowError`` (exit 70).
_MAX_WIRE_COUNT: Final = 2**63 - 1

_PINNED_QUESTIONS: Final[dict[str, dict[str, Any]]] = {
    NOUL_QUESTION_ID: {_KINDED: _KIND_NOUL, _INSTRUCTIONS: NOUL_INSTRUCTIONS},
    CHOICE_QUESTION_ID: {
        _KINDED: _KIND_CHOICE,
        _INSTRUCTIONS: CHOICE_INSTRUCTIONS,
        _CRITERIA: {option: None for option in _PINNED_OPTIONS},
    },
}
# The body's ``questions`` payload on the product path, read-only: the two pinned questions,
# always this map. A deliberately malformed questions payload is the startup probe's (S-83)
# and rides ``build_probe_body``, never ``build_body``.
PINNED_QUESTIONS: Final[Mapping[str, Mapping[str, Any]]] = MappingProxyType(_PINNED_QUESTIONS)


def package_classifier_root() -> Traversable:
    """The package directory holding the classifier prompt assets (the adapter's asset loader)."""
    return files("martes").joinpath("prompts", "classifier")


def _invalid(reason_code: str) -> ConfigInvalid:
    return ConfigInvalid(_KEY, layer="package", reason_code=reason_code)


# --------------------------------------------------------------------------- the wrapper asset


@dataclass(frozen=True)
class ClassifierWrapper:
    """One tag's placement wrapper (S-34): where the policy text and the request go."""

    model_tag: str
    policy_file: str
    policy_message_role: str
    request_prefix: str
    request_suffix: str
    file_name: str


def _read_wrapper(node: Traversable) -> dict[str, Any]:
    try:
        data = node.read_bytes()
    except OSError:
        raise _invalid("classifier_wrapper_unreadable") from None
    if len(data) > _MAX_WRAPPER_BYTES:
        raise _invalid("classifier_wrapper_too_large")
    try:
        document: Any = parse_json_strict(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise _invalid("classifier_wrapper_invalid") from None
    if not isinstance(document, dict):
        raise _invalid("classifier_wrapper_invalid")
    return document


def _wrapper_from(document: dict[str, Any], file_name: str) -> ClassifierWrapper:
    keys = set(document)
    if not _WRAPPER_REQUIRED <= keys or not keys <= _WRAPPER_KEYS:
        raise _invalid("classifier_wrapper_shape")
    if document["schema"] != WRAPPER_SCHEMA:
        raise _invalid("classifier_wrapper_schema")
    status = document.get("status", "")
    tag, policy_file = document["model_tag"], document["policy_file"]
    prefix, suffix = document["request_prefix"], document["request_suffix"]
    if not all(type(v) is str for v in (status, tag, policy_file, prefix, suffix)):
        raise _invalid("classifier_wrapper_shape")
    if not tag or policy_file != "policy.md":
        raise _invalid("classifier_wrapper_policy_file")
    # The policy text may ride the system message or a leading user message; the request rides
    # a user message, always: a framing never moves request text into a system role.
    if document["policy_message_role"] not in ("system", "user"):
        raise _invalid("classifier_wrapper_roles")
    if document["request_message_role"] != "user":
        raise _invalid("classifier_wrapper_roles")
    if len(prefix) > _FRAMING_LIMIT or len(suffix) > _FRAMING_LIMIT:
        raise _invalid("classifier_wrapper_framing")
    return ClassifierWrapper(
        model_tag=tag,
        policy_file=policy_file,
        policy_message_role=document["policy_message_role"],
        request_prefix=prefix,
        request_suffix=suffix,
        file_name=file_name,
    )


def load_wrapper(tag: str, root: Traversable | None = None) -> ClassifierWrapper:
    """The wrapper whose ``model_tag`` is ``tag`` (exactly one), from the package classifier dir."""
    base = package_classifier_root() if root is None else root
    try:
        names = sorted(
            child.name for child in base.iterdir() if _WRAPPER_NAME.fullmatch(child.name)
        )
    except OSError:
        raise _invalid("classifier_wrapper_unreadable") from None
    found: list[ClassifierWrapper] = []
    for name in names:
        document = _read_wrapper(base.joinpath(name))
        if document.get("model_tag") == tag:
            found.append(_wrapper_from(document, name))
    if not found:
        raise _invalid("classifier_wrapper_missing")
    if len(found) > 1:
        raise _invalid("classifier_wrapper_ambiguous")
    return found[0]


def wrapper_for_pin(
    pin: str | None, entries: Sequence[TagEntry], root: Traversable | None = None
) -> ClassifierWrapper:
    """The wrapper whose model's listed digest equals ``pin``: the digest-keyed fallback.

    The wrapper-side join (D-14 MUST-2; S-70-r1): for each ``wrapper.*.json`` file, the listed
    entry of its own ``model_tag`` (normalised with the shipped ``full_tag``) is looked up in
    ``entries`` and its digest compared with ``pin``. The resolver never enumerates the tag list
    by digest, so the tag multiplicity behind one observed digest cannot reach the decision. A
    wrapper whose model has no entry, a ``None`` digest or an ambiguous entry contributes no
    match -- absence can only remove candidates, never redirect selection; zero matches refuse
    ``classifier_wrapper_missing`` and two or more refuse ``classifier_wrapper_ambiguous`` (no
    tie-break). ``pin`` is the configured value (``RoleBinding.digest_pin``), never the
    requested tag's live digest, and the caller resolves exactly once, before the call -- so a
    mid-call re-point stays a ``ModelIdentityChanged`` at the after-check, never a re-resolution.
    A ``None`` pin never admits (fail closed).

    ``wrapper_resolution`` is deliberately absent from the ``llm_classifier_call`` event until a
    second wrapper ships (FU-M1-105; dissent memo item D-16-DM-2).
    """
    base = package_classifier_root() if root is None else root
    try:
        names = sorted(
            child.name for child in base.iterdir() if _WRAPPER_NAME.fullmatch(child.name)
        )
    except OSError:
        raise _invalid("classifier_wrapper_unreadable") from None
    if pin is None:
        raise _invalid("classifier_wrapper_missing")
    found: list[ClassifierWrapper] = []
    for name in names:
        document = _read_wrapper(base.joinpath(name))
        tag = document.get("model_tag")
        if not isinstance(tag, str) or not tag:
            # A document without a resolvable model tag is never a candidate; a matching-tag
            # document's own shape failures surface through ``_wrapper_from`` below, as in
            # ``load_wrapper``.
            continue
        try:
            entry = find_entry(entries, full_tag(tag))
        except TagsUnreadable:
            continue  # the wrapper's model lists ambiguously: no match, never an error here
        if entry is None or entry.digest is None or entry.digest != pin:
            continue
        found.append(_wrapper_from(document, name))
    if not found:
        raise _invalid("classifier_wrapper_missing")
    if len(found) > 1:
        raise _invalid("classifier_wrapper_ambiguous")
    return found[0]


# ---------------------------------------------------------------------------- the seam request


def _closed_body(
    *, model: str, state: str | Mapping[str, Any], questions: Mapping[str, Any], keep_alive: str
) -> bytes:
    """The seam body: exactly the four keys of G1a6 section 2.2.2, from a closed shape only.

    The one construction point of every classifier body the product or the probe sends; the
    closed-key guard raises (never sends) if a future edit grows the body. Without ``sort_keys``,
    so the choice criteria's pinned option order survives serialization: the reply's
    ``probabilities`` object is read against the pinned option ids the request carried.
    """
    body: dict[str, Any] = {
        "model": model,
        "state": state,
        "questions": dict(questions),
        "keep_alive": keep_alive,
    }
    if set(body) != BODY_KEYS:
        # An internal invariant, not a response refusal: the caller is C-06's own builder.
        raise LlmPathRefused("classifier_body_keys")
    return json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _messages(state: Mapping[str, Any], *, product: bool = False) -> list[Mapping[str, Any]]:
    if set(state) != STATE_KEYS:
        raise TypeError("the classifier's state is a ``{'messages': [...]}`` mapping")
    messages = state["messages"]
    if not isinstance(messages, list) or not messages:
        raise TypeError("the classifier's state carries its messages as a non-empty list")
    if product and len(messages) != 2:
        raise TypeError(
            "the product's classifier state is exactly two messages (policy text, request)"
        )
    for message in messages:
        if not isinstance(message, Mapping) or set(message) != {"role", "content"}:
            raise TypeError("a classifier state message is a ``{role, content}`` pair")
        if message["role"] not in ("system", "user") or type(message["content"]) is not str:
            raise TypeError("a classifier state message is role system/user with str content")
    return list(messages)


def build_body(
    *,
    tag: str,
    wrapper: ClassifierWrapper,
    policy_text: str,
    request: RequestDerived,
    keep_alive: str,
) -> bytes:
    """The seam body for one product classifier call (see the module docstring).

    The only place the request is revealed; the bytes it returns hold request text and are
    handed to the transport and nowhere else. ``request`` is the ``RequestDerived`` the run
    carries; ``keep_alive`` is configuration, never ``0`` and never an unload instruction.
    """
    if type(request) is not RequestDerived:
        raise TypeError("the classifier reads a RequestDerived request only")
    user = wrapper.request_prefix + request.reveal() + wrapper.request_suffix
    state = {
        "messages": [
            {"role": wrapper.policy_message_role, "content": policy_text},
            {"role": "user", "content": user},
        ]
    }
    _messages(state, product=True)
    return _closed_body(model=tag, state=state, questions=_PINNED_QUESTIONS, keep_alive=keep_alive)


def build_probe_body(
    *,
    model: str,
    state: str | Mapping[str, Any],
    questions: Mapping[str, Any],
    keep_alive: str,
) -> bytes:
    """The seam body for one startup-probe call (S-83): package-fixed state and questions.

    The probe-only builder: reachable from the startup probe only (F-33c's four body shapes all
    pass through ``_closed_body``, so the key set is **exactly** ``{model, state, questions,
    keep_alive}`` on the probe's normal, deliberately-malformed and polarity bodies alike --
    differing only in the ``questions`` payload, never in the key set). ``questions`` is the
    probe's own payload, sent as given (a deliberately malformed payload is its purpose);
    ``state`` is a package-fixed ``messages`` mapping or a plain string, never a request.
    """
    if not isinstance(state, str):
        _messages(state)
    return _closed_body(model=model, state=state, questions=questions, keep_alive=keep_alive)


# -------------------------------------------------------------------------- the response record


@dataclass(frozen=True, slots=True)
class Envelope:
    """The decision response's raw answers map and usage counts.

    A-35: ``output_tokens`` may be absent. The ``answers`` map is classifier output: nothing
    downstream of :func:`parse_answers`'s validated record may read it again.
    """

    answers: Mapping[str, Any]
    input_tokens: int
    output_tokens: int | None


def _refuse_constant(_: str) -> Any:
    raise ValueError("a non-finite constant")


def _count(value: object) -> int:
    if type(value) is int and value >= 0:
        if value > _MAX_WIRE_COUNT:
            # Beyond any token count and beyond SQLite's INTEGER: an unusable envelope, not an
            # ``OverflowError`` at the ledger bind (S-62a-r F-01).
            raise ValidationFailed("policy_decision", "classifier_envelope_invalid")
        return value
    return 0


def _token(value: object) -> int | None:
    """The route's token count as recorded (A-35: absent means absent, never ``0``)."""
    if type(value) is int and value >= 0:
        if value > _MAX_WIRE_COUNT:
            raise ValidationFailed("policy_decision", "classifier_envelope_invalid")
        return value
    return None


def parse_envelope(body: bytes) -> Envelope:
    """The decision response's answers map and usage counts.

    ``ValidationFailed("policy_decision", "classifier_envelope_invalid")`` for anything that is
    not the documented envelope (not JSON, non-object, no answers object, a non-finite literal,
    or a ``usage`` count outside the 63-bit integer domain). No value of the body but the answers
    map is kept; the map itself is still unvalidated model output until ``parse_answers`` refuses
    or accepts it.
    """
    try:
        document = json.loads(body.decode("utf-8"), parse_constant=_refuse_constant)
    except (UnicodeDecodeError, ValueError):
        raise ValidationFailed("policy_decision", "classifier_envelope_invalid") from None
    answers = document.get("answers") if isinstance(document, dict) else None
    if not isinstance(answers, dict):
        raise ValidationFailed("policy_decision", "classifier_envelope_invalid")
    usage = document.get("usage")
    usage = usage if isinstance(usage, dict) else {}
    return Envelope(
        answers=answers,
        input_tokens=_count(usage.get("input_tokens")),
        output_tokens=_token(usage.get("output_tokens")),
    )


# ------------------------------------------------------------------------------ the answers


@dataclass(frozen=True, slots=True)
class ChoiceAnswer:
    """One validated choice answer: the option id and the distribution in pinned order."""

    choice: str
    probabilities: tuple[float, ...]


@dataclass(frozen=True, slots=True)
class DecisionAnswers:
    """The validated answers of one decision reply, by question id (design round-3 §3.5).

    A read-only mapping of every question id asked to its validated answer value: a noul
    question validates to its P(true) ``float`` (G1a6 section 2.2.5), a choice question to its
    :class:`ChoiceAnswer` (option id from the question's pinned criteria, the probabilities in
    that pinned order). Built only by ``parse_answers``; the composition (C-02) reads the two
    pinned ids' values, and a value's only escapes are ``PolicyDecision`` and the closed
    counters.
    """

    answers: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "answers", MappingProxyType(dict(self.answers)))


def _numeric(value: object) -> float:
    """The answer numeric, refusing the two non-numeric invalid classes in order."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationFailed("policy_decision", "classifier_response_invalid")
    try:
        number = float(value)
    except OverflowError:
        # A wire integer wider than a C double (a 400-digit literal): a finite value outside
        # the representable range. Refused as out-of-range; it must never escape ``float()`` as
        # an uncaught ``OverflowError`` mapped to exit 70 (S-62a-r F-01).
        raise ValidationFailed("policy_decision", "classifier_value_out_of_range") from None
    if math.isnan(number) or math.isinf(number):
        # ``1e999`` parses to ``inf``: under a naive ``>= 0.70`` it refused everything silently
        # (round-3 design section 6.3, the float-overflow note).
        raise ValidationFailed("policy_decision", "classifier_value_non_finite")
    return number


def _probability(value: object) -> float:
    number = _numeric(value)
    if number < 0.0 or number > 1.0:
        raise ValidationFailed("policy_decision", "classifier_value_out_of_range")
    return number


def parse_answers(answers: Mapping[str, Any], questions: Mapping[str, Any]) -> DecisionAnswers:
    """The strict numeric parser of a decision response (G1a6 section 2.2.11).

    The response answers exactly the questions sent, once each: an extra, missing or unknown
    question id is an unknown key, never a pass. The answer of each question matches its kind:
    a ``noul`` question's answer carries ``noul``, a finite number in ``[0, 1]``; a ``choice``
    question's answer carries ``choice`` -- an option id of the question's pinned criteria
    (**the option-id identity check, not a count check**) -- and ``probabilities``, a JSON object
    keyed by the option id (round-3 design section 2.x; S-82 round-1 F-1) whose key set is
    exactly the criteria's pinned option ids, every value a finite number in ``[0, 1]``, with
    ``choice`` a maximum of ``probabilities`` and the read going through the pinned option order
    into :attr:`ChoiceAnswer.probabilities`. Documented-but-unused keys of an answer object
    (``confidence``, ``score``, G1a6 section 2.2.11) are not read and do not invalidate the
    answer. Any other answer of a kind this parser knows nothing about must still be an object,
    and nothing more.
    """
    if not isinstance(answers, Mapping) or set(answers) != set(questions):
        raise ValidationFailed("policy_decision", "classifier_response_invalid")
    validated: dict[str, Any] = {}
    for question_id, question in questions.items():
        answer = answers[question_id]
        kind = question.get(_KINDED) if isinstance(question, Mapping) else None
        if kind == _KIND_NOUL:
            if not isinstance(answer, dict) or _NOUL_FIELD not in answer:
                raise ValidationFailed("policy_decision", "classifier_response_invalid")
            validated[question_id] = _probability(_numeric(answer[_NOUL_FIELD]))
        elif kind == _KIND_CHOICE:
            criteria = question.get(_CRITERIA)
            option_ids = tuple(criteria) if isinstance(criteria, Mapping) else ()
            if not isinstance(answer, dict):
                raise ValidationFailed("policy_decision", "classifier_response_invalid")
            # The pinned build answers a choice question with ``probabilities`` as an object
            # keyed by the option id (S-82 round-1 F-1; design round-3 section 2.x) -- the only
            # shape read, never a positional array. The key set must equal the pinned option
            # ids exactly: a missing or extra key is the same refusal as a mismatched option
            # count, and the values are read through the pinned option order into the
            # ``ChoiceAnswer`` the composition already reads.
            probabilities_raw = answer.get(_PROBABILITY_FIELD)
            if not isinstance(probabilities_raw, Mapping) or (
                set(probabilities_raw) != set(option_ids)
            ):
                raise ValidationFailed("policy_decision", "classifier_response_invalid")
            probabilities = tuple(
                _probability(_numeric(probabilities_raw[option])) for option in option_ids
            )
            choice_raw = answer.get(_CHOICE_FIELD)
            if not isinstance(choice_raw, str) or choice_raw not in option_ids:
                # An off-vocabulary ``choice`` fails the option-id identity check; accepting any
                # in-range id, or only counting ids, is what the check exists to close.
                raise ValidationFailed("policy_decision", "classifier_response_invalid")
            if probabilities[list(option_ids).index(choice_raw)] != max(probabilities):
                raise ValidationFailed("policy_decision", "classifier_choice_inconsistent")
            validated[question_id] = ChoiceAnswer(choice=choice_raw, probabilities=probabilities)
        else:
            # A kind outside the pinned two: the answer must still be an object, and only that.
            if not isinstance(answer, dict):
                raise ValidationFailed("policy_decision", "classifier_response_invalid")
            validated[question_id] = dict(answer)
    return DecisionAnswers(answers=validated)


# ------------------------------------------------------------------------------ the sealed reply


@final
class ClassifierReply:
    """What ``DaemonClient.classify`` / ``classify_fixed`` return: the sealed decision record.

    Sealed: it is built only by the daemon client's calls (``_mint``), and ``reply_minted``
    tells the ``GatePass`` issuer that one came from a real call. It is not a dataclass, so
    ``dataclasses.replace`` cannot make a variant of a genuine reply, and it is immutable,
    final, and never copied or pickled. ``content`` is a frozen, validated ``DecisionAnswers``:
    the composition (C-02) reads it directly. ``run_id`` is the run the call was made in;
    ``input_tokens``/``output_tokens`` are the route's usage metadata (``output_tokens`` may be
    absent, A-35); ``truncated``/``done_reason`` retire with the seam (no generation
    truncation, round-3 design section 3.5).
    """

    __slots__ = (
        "__weakref__",
        "call_id",
        "content",
        "duration_ms",
        "input_tokens",
        "model_digest",
        "model_tag",
        "output_tokens",
        "prompt_id",
        "prompt_sha256",
        "prompt_version",
        "run_id",
    )

    run_id: str
    model_tag: str
    model_digest: str
    prompt_id: str
    prompt_version: str
    prompt_sha256: str
    call_id: int
    input_tokens: int
    output_tokens: int | None
    duration_ms: float
    content: DecisionAnswers

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("ClassifierReply is final")

    def __init__(
        self,
        *,
        run_id: str,
        model_tag: str,
        model_digest: str,
        prompt_id: str,
        prompt_version: str,
        prompt_sha256: str,
        call_id: int,
        input_tokens: int,
        output_tokens: int | None,
        duration_ms: float,
        content: DecisionAnswers,
        _mint: object = None,
    ) -> None:
        if _mint is not _MINT:
            raise TypeError("a ClassifierReply comes only from the daemon client's decision calls")
        values: dict[str, Any] = {
            "run_id": run_id,
            "model_tag": model_tag,
            "model_digest": model_digest,
            "prompt_id": prompt_id,
            "prompt_version": prompt_version,
            "prompt_sha256": prompt_sha256,
            "call_id": call_id,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "duration_ms": duration_ms,
            "content": content,
        }
        for name, value in values.items():
            object.__setattr__(self, name, value)
        _MINTED.add(self)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("a ClassifierReply is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError("a ClassifierReply is immutable")

    def __repr__(self) -> str:
        # FU-M1-13: the call id is never a log field (SEC-04), so it never rides the repr either
        # (S-62a F-04): any repr of a reply that reaches a message can carry no correlation id.
        return f"ClassifierReply(tokens={self.output_tokens})"

    def __reduce_ex__(self, protocol: object) -> Any:
        raise TypeError("a ClassifierReply is never pickled or copied")

    def __copy__(self) -> Any:
        raise TypeError("a ClassifierReply is never pickled or copied")

    def __deepcopy__(self, memo: object) -> Any:
        raise TypeError("a ClassifierReply is never pickled or copied")


def mint_reply(
    envelope: Envelope,
    answers: DecisionAnswers,
    *,
    run_id: str,
    model_tag: str,
    model_digest: str,
    prompt_id: str,
    prompt_version: str,
    prompt_sha256: str,
    call_id: int,
    duration_ms: float,
) -> ClassifierReply:
    """Build the sealed reply (called by the daemon client's decision calls, and nowhere else)."""
    return ClassifierReply(
        run_id=run_id,
        model_tag=model_tag,
        model_digest=model_digest,
        prompt_id=prompt_id,
        prompt_version=prompt_version,
        prompt_sha256=prompt_sha256,
        call_id=call_id,
        input_tokens=envelope.input_tokens,
        output_tokens=envelope.output_tokens,
        duration_ms=duration_ms,
        content=answers,
        _mint=_MINT,
    )


def reply_minted(value: object) -> bool:
    """True only for a ``ClassifierReply`` that ``mint_reply`` built (exact type)."""
    return type(value) is ClassifierReply and value in _MINTED
