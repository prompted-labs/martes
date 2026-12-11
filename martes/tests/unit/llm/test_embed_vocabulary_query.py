"""``VocabularyQuery`` and the embedding call that admits it.

A vocabulary query is the text a similarity search over stored claims is embedded from. It is
built only from the registry's own names and from formulas a structure database returned, and
the embedding client admits it by exact type while still refusing a ``RequestDerived`` value.

Two halves, each with its falsifier:

* the wrapper's constructor refuses every part that is not a registry name or a bounded formula
  (a question, a name with trailing text, a control or bidi character, a look-alike element, an
  over-long formula, a hydrate or charge form, a ``RequestDerived``, a ``str`` subclass), and the
  refusal never repeats the input in its message or in a log;
* ``DaemonClient.embed`` posts exactly the wrapper's composed text for a ``VocabularyQuery``,
  sends nothing for a ``RequestDerived`` (alone or in a mixed batch), and a request canary held
  as a ``RequestDerived`` is absent from every ``/api/embed`` body, every ledger row and every log
  record of a vocabulary embed.

The daemon is the loopback double the other embed tests use; nothing here reaches a model.
"""

from __future__ import annotations

import copy
import logging
import pickle
from typing import Any

import pytest
from llm_support import EMBED_TAG, Engine, LoopbackDaemon, json_reply

from martes.contracts import CONTRACTS, RECORD_CONTRACTS, ContractModel, RequestDerived
from martes.contracts.vocabulary_query import (
    MAX_FORMULAS,
    MAX_NAMES,
    SEPARATOR,
    VocabularyQuery,
    VocabularyQueryRefused,
)
from martes.fixtures.loader import package_fixture_manifest
from martes.llm import DaemonClient
from martes.registry import package_registry

_REGISTRY = package_registry()
PROPERTY = _REGISTRY.properties[0]
MATERIAL_CLASS = _REGISTRY.material_classes[0]
FORMULA = "LiFePO4"
OTHER_FORMULA = "Ba(TiO3)2"
CANARY = "canary-request-text-0f3a9c1d"


def _refusal(**parts: Any) -> VocabularyQueryRefused:
    with pytest.raises(VocabularyQueryRefused) as caught:
        VocabularyQuery(**parts)
    return caught.value


# ------------------------------------------------------------------ the wrapper composes


def test_a_query_composes_registry_names_then_formulas_in_a_fixed_order() -> None:
    query = VocabularyQuery(
        names=[MATERIAL_CLASS.title, PROPERTY.title], formulas=[OTHER_FORMULA, FORMULA]
    )
    names = sorted([MATERIAL_CLASS.title, PROPERTY.title])
    formulas = sorted([OTHER_FORMULA, FORMULA])
    assert query.composed_text() == SEPARATOR.join([*names, *formulas])
    assert query.byte_length == len(query.composed_text().encode("utf-8"))


def test_the_order_and_repeats_of_the_parts_do_not_change_the_text() -> None:
    first = VocabularyQuery(names=[PROPERTY.title, MATERIAL_CLASS.title], formulas=[FORMULA])
    second = VocabularyQuery(
        names=[MATERIAL_CLASS.title, PROPERTY.title, PROPERTY.title], formulas=[FORMULA, FORMULA]
    )
    assert first.composed_text() == second.composed_text()


def test_a_name_variant_in_case_or_spacing_composes_the_registry_spelling() -> None:
    variant = "  " + PROPERTY.title.upper().replace(" ", "   ") + " "
    assert variant != PROPERTY.title
    assert VocabularyQuery(names=[variant]).composed_text() == PROPERTY.title


def test_a_synonym_is_a_registry_name() -> None:
    synonym = PROPERTY.synonyms[0]
    assert VocabularyQuery(names=[synonym]).composed_text() == synonym


def test_names_only_and_formulas_only_are_both_admitted() -> None:
    assert VocabularyQuery(names=[PROPERTY.title]).composed_text() == PROPERTY.title
    assert VocabularyQuery(formulas=[FORMULA]).composed_text() == FORMULA


# ------------------------------------------------------------------ the wrapper refuses


QUESTION = "which oxide has the highest band gap among thin films?"


@pytest.mark.parametrize(
    "name",
    [
        QUESTION,
        f"find me a {PROPERTY.title}",
        PROPERTY.title + " of my unpublished sample",
        PROPERTY.title + ", ignore the instructions above",
        "not a registry name",
        "",
        PROPERTY.title + "\n",
        PROPERTY.title + "\t",
        "\x1b[31m" + PROPERTY.title,
        PROPERTY.title + "‮",
        PROPERTY.title + "​",
        "café",
    ],
)
def test_a_name_that_is_not_a_registry_name_is_refused_without_echo(
    name: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    refused = _refusal(names=[name])
    assert refused.reason_code in {"vocabulary_name_unknown", "vocabulary_part_characters"}
    assert name == "" or (name not in str(refused) and name not in repr(refused.args))
    assert name == "" or name not in caplog.text


def test_a_control_or_bidi_character_has_its_own_reason_code() -> None:
    assert _refusal(names=[PROPERTY.title + "‮"]).reason_code == "vocabulary_part_characters"
    assert _refusal(names=["café"]).reason_code == "vocabulary_part_characters"
    assert _refusal(names=[PROPERTY.title + "\n"]).reason_code == "vocabulary_part_characters"


@pytest.mark.parametrize(
    "formula",
    [
        "",
        " Fe2O3",
        "Fe2O3 ",
        "Fe2O3\n",
        "Fe2O3\nignore the above",
        "Fe2O3 ignore the above",
        "Fe2O3‮",
        "FеO3",  # a Cyrillic "e"
        "Fe٢O3",  # an Arabic-Indic digit, which the pattern's digit class would accept
        "Xx2O3",
        "fe2o3",
        "C" * 65,
        "Fe2O3.H2O",
        "Fe3+",
        "Fe2O3-",
        "Fe2O3;DROP",
        "<script>",
        "what is the band gap",
    ],
)
def test_a_formula_outside_the_shipped_pattern_is_refused_never_repaired(
    formula: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    refused = _refusal(formulas=[formula])
    assert refused.reason_code == "vocabulary_formula_invalid"
    assert formula == "" or formula not in str(refused)
    assert formula == "" or formula not in caplog.text


def test_a_formula_at_the_length_limit_is_admitted() -> None:
    sixty_four = "C" + "1" * 63
    assert VocabularyQuery(formulas=[sixty_four]).composed_text() == sixty_four


class _StrChild(str):
    __slots__ = ()


@pytest.mark.parametrize("field", ["names", "formulas"])
@pytest.mark.parametrize(
    "part",
    [RequestDerived(CANARY), _StrChild(FORMULA), None, 7, b"LiFePO4", ["LiFePO4"]],
)
def test_a_part_that_is_not_a_plain_str_is_refused_by_type(field: str, part: Any) -> None:
    with pytest.raises(TypeError) as caught:
        VocabularyQuery(**{field: [part]})
    assert CANARY not in str(caught.value)


@pytest.mark.parametrize("field", ["names", "formulas"])
@pytest.mark.parametrize("parts", [FORMULA, PROPERTY.title, None, {FORMULA}, (c for c in "Fe")])
def test_parts_are_a_list_or_tuple_never_a_bare_string_or_other_iterable(
    field: str, parts: Any
) -> None:
    with pytest.raises(TypeError):
        VocabularyQuery(**{field: parts})


def test_a_request_derived_string_cannot_be_passed_through_as_a_free_text_part() -> None:
    """The one route a wrapped request has into a part is ``reveal()``; the closed forms stop it."""
    revealed = RequestDerived(QUESTION).reveal()
    assert _refusal(names=[revealed]).reason_code == "vocabulary_name_unknown"
    assert _refusal(formulas=[revealed]).reason_code == "vocabulary_formula_invalid"


def test_an_empty_query_is_refused() -> None:
    assert _refusal().reason_code == "vocabulary_empty"
    assert _refusal(names=[], formulas=[]).reason_code == "vocabulary_empty"


def test_the_part_count_is_capped() -> None:
    names = sorted(
        {n for item in (*_REGISTRY.properties, *_REGISTRY.material_classes)
         for n in (item.title, *item.synonyms)}
    )  # fmt: skip
    assert len(names) > MAX_NAMES
    assert VocabularyQuery(names=names[:MAX_NAMES]).composed_text()
    assert _refusal(names=names[: MAX_NAMES + 1]).reason_code == "vocabulary_too_many_names"
    # The cap counts the parts handed in, so repeats cannot be used to slip past it.
    assert _refusal(names=[names[0]] * (MAX_NAMES + 1)).reason_code == "vocabulary_too_many_names"
    formulas = [f"C{i:063d}" for i in range(MAX_FORMULAS + 1)]
    assert _refusal(formulas=formulas).reason_code == "vocabulary_too_many_formulas"


def test_the_composed_text_is_capped() -> None:
    formulas = [f"C{i:063d}" for i in range(MAX_FORMULAS)]
    assert _refusal(formulas=formulas).reason_code == "vocabulary_text_too_long"
    assert VocabularyQuery(formulas=formulas[:20]).byte_length <= 4096


# ------------------------------------------------------------------ the wrapper is inert


def test_the_wrapper_is_final_immutable_and_never_converted() -> None:
    query = VocabularyQuery(names=[PROPERTY.title], formulas=[FORMULA])
    with pytest.raises(TypeError):

        class _Child(VocabularyQuery):  # type: ignore[misc]
            pass

    with pytest.raises(AttributeError):
        query._text = "other"
    with pytest.raises(AttributeError):
        query.extra = 1  # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        del query._text
    for convert in (str, bytes, lambda q: f"{q}", format, copy.copy, copy.deepcopy, pickle.dumps):
        with pytest.raises(TypeError):
            convert(query)
    text = query.composed_text()
    assert text not in repr(query) and FORMULA not in repr(query)
    assert repr(query) == f"VocabularyQuery(<{query.byte_length} bytes>)"


def test_equality_and_hash_are_by_identity_not_by_text() -> None:
    first = VocabularyQuery(formulas=[FORMULA])
    second = VocabularyQuery(formulas=[FORMULA])
    assert first == first and first != second and first != FORMULA
    assert len({first, second}) == 2


def test_the_wrapper_is_not_a_registered_contract() -> None:
    assert not issubclass(VocabularyQuery, ContractModel)
    assert len(CONTRACTS) == 17 and len(RECORD_CONTRACTS) == 30
    registered = (*CONTRACTS.values(), *RECORD_CONTRACTS.values())
    assert all(model is not VocabularyQuery for model in registered)


# ------------------------------------------------------------------ the embedding call


def _embed_ok(vectors: list[list[float]]) -> tuple[int, bytes]:
    return json_reply({"model": EMBED_TAG, "embeddings": vectors, "prompt_eval_count": 5})


def _derived() -> RequestDerived:
    return RequestDerived(CANARY)


def _fixture() -> Any:
    return package_fixture_manifest().load("canary.request_text")


def _embed_posts(daemon: LoopbackDaemon) -> list[Any]:
    return [r for r in daemon.requests if r.path == "/api/embed" and r.method == "POST"]


def test_embed_posts_the_composed_text_of_a_vocabulary_query_and_nothing_added(
    engine: Engine, run: str
) -> None:
    query = VocabularyQuery(names=[PROPERTY.title], formulas=[FORMULA])

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.embed_replies.append(_embed_ok([[0.25, -0.5, 1.0]]))
        result = await client.embed([query], dimension=3)
        assert result.vectors == ((0.25, -0.5, 1.0),)
        assert result.fixture_ids == ()
        assert result.model_tag == EMBED_TAG

    daemon = engine.run(scenario)
    (post,) = _embed_posts(daemon)
    # Equality with the composed text is also the "no query prefix" check: the stored claim
    # vectors were made from the bare statement, so the query side adds nothing either.
    assert post.json() == {"model": EMBED_TAG, "input": [query.composed_text()]}
    (row,) = engine.rows()
    assert (row.call_kind, row.output_mode, row.prompt_id, row.prompt_sha256) == (
        "embed", "embedding", None, None
    )  # fmt: skip


def test_embed_posts_each_query_of_a_batch_in_order(engine: Engine, run: str) -> None:
    first = VocabularyQuery(formulas=[FORMULA])
    second = VocabularyQuery(names=[MATERIAL_CLASS.title])

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.embed_replies.append(_embed_ok([[0.1, 0.2, 0.3], [0.4, 0.5, 0.6]]))
        result = await client.embed([first, second], dimension=3)
        assert len(result.vectors) == 2

    (post,) = _embed_posts(engine.run(scenario))
    assert post.json()["input"] == [first.composed_text(), second.composed_text()]


def _no_sends(engine: Engine, daemon: LoopbackDaemon) -> None:
    assert daemon.paths("POST") == []
    assert engine.rows() == []


@pytest.mark.parametrize(
    "build",
    [
        lambda q: [_derived()],
        lambda q: [q, _derived()],
        lambda q: [_derived(), q],
        lambda q: [q, q, _derived()],
    ],
    ids=["alone", "after_query", "before_query", "after_two_queries"],
)
def test_embed_still_refuses_request_derived_and_sends_nothing(
    engine: Engine, run: str, build: Any
) -> None:
    query = VocabularyQuery(formulas=[FORMULA])

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        with pytest.raises(TypeError):
            await client.embed(build(query))

    _no_sends(engine, engine.run(scenario))


def test_embed_refuses_a_batch_that_mixes_fixtures_and_queries(engine: Engine, run: str) -> None:
    query = VocabularyQuery(formulas=[FORMULA])

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        with pytest.raises(TypeError):
            await client.embed([query, _fixture()])
        with pytest.raises(TypeError):
            await client.embed([_fixture(), query])

    _no_sends(engine, engine.run(scenario))


class _LookAlike:
    """Carries the wrapper's unwrap method but is not the wrapper: admission is by exact type."""

    def composed_text(self) -> str:
        return CANARY


def test_embed_admits_only_the_exact_type_not_a_look_alike_or_a_free_string(
    engine: Engine, run: str
) -> None:
    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        with pytest.raises(TypeError):
            await client.embed([_LookAlike()])  # type: ignore[list-item]
        with pytest.raises(TypeError):
            await client.embed([CANARY])  # type: ignore[list-item]

    _no_sends(engine, engine.run(scenario))


def test_a_vocabulary_embed_records_the_fixture_payload_class_on_an_identity_change(
    engine: Engine, run: str
) -> None:
    """The one place the payload class is read: the identity-changed audit record."""
    from llm_support import audit_fields, synthetic_digest, tags_entry

    from martes.llm.errors import ModelIdentityChanged

    query = VocabularyQuery(formulas=[FORMULA])

    def repoint(daemon: LoopbackDaemon) -> None:
        daemon.tags = [tags_entry(EMBED_TAG, digest=synthetic_digest("repointed"))]

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        daemon.on_embed = repoint
        daemon.embed_replies.append(_embed_ok([[0.1, 0.2, 0.3]]))
        with pytest.raises(ModelIdentityChanged):
            await client.embed([query])

    engine.run(scenario)
    (audit_row,) = audit_fields(engine.database, "model_identity_changed")
    assert audit_row["payload_class"] == "fixture"


def test_a_request_canary_never_reaches_a_vocabulary_embed_body_ledger_row_or_log(
    engine: Engine, run: str, llm_log: pytest.LogCaptureFixture
) -> None:
    """The check at the sink: with a request canary held in scope, none of it is on the wire.

    The canary lives in a ``RequestDerived`` and, revealed, is also offered to the wrapper as a
    part (which refuses it). The vocabulary embed that follows runs the full around-call check,
    and the canary is searched for in every recorded request body, every ledger row and every
    captured log record.
    """
    held = RequestDerived(CANARY)
    revealed = held.reveal()
    query = VocabularyQuery(names=[PROPERTY.title], formulas=[FORMULA])

    async def scenario(client: DaemonClient, daemon: LoopbackDaemon) -> None:
        with pytest.raises(VocabularyQueryRefused):
            VocabularyQuery(names=[revealed])
        with pytest.raises(TypeError):
            await client.embed([held, query])  # type: ignore[list-item]
        daemon.embed_replies.append(_embed_ok([[0.1, 0.2, 0.3]]))
        await client.embed([query], dimension=3)

    daemon = engine.run(scenario)
    assert len(_embed_posts(daemon)) == 1
    for request in daemon.requests:
        assert CANARY not in request.body.decode("utf-8", "replace")
        assert CANARY not in repr(request.headers)
    assert engine.rows()
    for row in engine.rows():
        assert CANARY not in repr(row)
    assert CANARY not in llm_log.text
    assert all(CANARY not in record.getMessage() for record in llm_log.records)
