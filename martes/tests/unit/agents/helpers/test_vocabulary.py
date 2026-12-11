"""The helper query vocabulary filter (plan S-94; design:641; F-25).

Off-vocabulary terms are dropped in code; a filtered query that would be empty is refused;
a multi-word synonym is not a term (it cannot travel as one ``martes.helper_query/1`` term);
duplicates collapse; order is the candidate order. No refusal ever quotes a term.
"""

from __future__ import annotations

import pytest

from martes.agents.helpers.errors import HelperRefused
from martes.agents.helpers.vocabulary import HelperVocabulary, term_shaped
from martes.contracts import HelperQuery


def _vocab(**over: object) -> HelperVocabulary:
    values: dict[str, object] = {
        "shared_terms": frozenset({"band gap", "cobalt oxide", "transport"}),
        "formulas": frozenset({"Co3O4", "LiCoO2"}),
        "element_symbols": frozenset({"Co", "Li", "O"}),
        "angle_keywords": ("experimental", "first_principles", "handbook"),
    }
    values.update(over)
    return HelperVocabulary(**values)  # type: ignore[arg-type]


def test_off_vocabulary_terms_are_dropped() -> None:
    vocabulary = _vocab()
    # Every kept token is a registry phrase (single-word form), a formula, a symbol or an
    # angle keyword; page words, pointer words and invented terms are dropped whole.
    kept = vocabulary.filter_terms(
        ["Co3O4", "page", "said", "cobalt", "handbook", "http://x.example/a"]
    )
    assert kept == ("Co3O4", "handbook")


def test_a_multi_word_synonym_is_not_a_term() -> None:
    vocabulary = _vocab()
    # "band gap" is a vocabulary member but cannot travel as one term (the contract refuses
    # interior whitespace), so the filter admits only its term-shaped members.
    assert "band gap" in vocabulary.shared_terms
    assert "band gap" not in vocabulary.admitted
    with pytest.raises(HelperRefused) as caught:
        vocabulary.filter_terms(["band", "gap"])
    assert caught.value.reason_code == "query_empty"


def test_an_empty_filtered_query_is_refused_with_its_fixed_code() -> None:
    for candidates in ([], ["nothing", "in", "vocabulary"], ["", "  "]):
        with pytest.raises(HelperRefused) as caught:
            _vocab().filter_terms(candidates)
        assert caught.value.reason_code == "query_empty"
    # A non-string token is dropped like any other off-vocabulary token; with no in-vacab
    # token left, the query is refused.
    with pytest.raises(HelperRefused):
        _vocab().filter_terms([7, None, "off-vocabulary"])


def test_a_nonstring_among_vocabulary_tokens_is_dropped_silently() -> None:
    assert _vocab().filter_terms(["Co", 7, "O"]) == ("Co", "O")


def test_duplicates_collapse_and_order_is_the_candidate_order() -> None:
    assert _vocab().filter_terms(["O", "Co3O4", "O", "first_principles", "O"]) == (
        "O",
        "Co3O4",
        "first_principles",
    )


def test_the_kept_terms_build_a_helper_query_value() -> None:
    kept = _vocab().filter_terms(["Co", "Co3O4", "first_principles"])
    query = HelperQuery(terms=list(kept))  # the contract accepts exactly what the filter kept
    assert query.terms == ["Co", "Co3O4", "first_principles"]


def test_the_refusal_never_quotes_a_term() -> None:
    with pytest.raises(HelperRefused) as caught:
        _vocab().filter_terms(["off-vocabulary-injection-term"])
    assert "off-vocabulary-injection-term" not in str(caught.value)


@pytest.mark.parametrize(
    ("term", "ok"),
    [
        ("Co", True),
        ("Co3O4", True),
        ("first_principles", True),
        ("band gap", False),
        (" lead", False),
        ("lead ", False),
        ("a\tb", False),
        ("", False),
        ("x" * 65, False),
        ("x" * 64, True),
        (7, False),
        (None, False),
    ],
)
def test_the_term_shape_is_the_contract_term(term: object, ok: bool) -> None:
    assert term_shaped(term) is ok
