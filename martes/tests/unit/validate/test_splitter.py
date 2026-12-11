"""The C-17 sentence splitter (``des`` §4.10 bullet 2; version ``martes.splitter/1``). Offline.

A structured sentence's text is re-split deterministically; one part means it was one rendered
sentence. The plants below are the forms a naive split would cut in two: a decimal, an
abbreviation, a name initial, a unit abbreviation before a formula, and a formula's own period.
"""

from __future__ import annotations

import pytest

from martes.validate.splitter import (
    SPLITTER,
    SPLITTER_VERSION,
    SentenceSplitter,
    split_sentences,
)


def test_the_splitter_returns_its_version() -> None:
    assert SPLITTER_VERSION == "martes.splitter/1"
    assert SPLITTER.version == SPLITTER_VERSION
    assert SentenceSplitter().version == SPLITTER_VERSION


def test_the_object_satisfies_the_splitter_port_shape() -> None:
    # m4_ports.Splitter: one sentence in, its parts out, as a tuple.
    assert SPLITTER.split("A sentence.") == ("A sentence.",)
    assert split_sentences("A sentence.") == ("A sentence.",)
    assert SPLITTER("A sentence.") == ("A sentence.",)


@pytest.mark.parametrize(
    "text",
    [
        "The band gap is 3.6 eV. It was measured at room temperature.",
        "The value is 1.5e-3 S/cm. It is small.",
        "See Fig. 2 for the curve.",
        "The value is 3.6 eV, e.g. the one at room temperature.",
        "Smith et al. Reported the value.",
        "J. Smith measured it.",
        "3 wt. NaCl was added.",
        "The gap is 3.6 eV. and then some",
        "LiFePO4. NaFePO4.",
    ],
)
def test_these_texts_are_one_or_more_rendered_sentences(text: str) -> None:
    parts = SPLITTER.split(text)
    assert parts and " ".join(parts) == " ".join(text.split())


def test_two_real_sentences_split_in_two() -> None:
    assert SPLITTER.split("The gap is 3.6 eV. It was measured.") == (
        "The gap is 3.6 eV.",
        "It was measured.",
    )
    # A formula that ends a sentence still breaks: ``BaTiO3.`` is a sentence end.
    assert len(SPLITTER.split("The candidates are BaTiO3. SrTiO3 is one.")) == 2


def test_an_empty_or_blank_text_has_no_sentences() -> None:
    assert SPLITTER.split("") == ()
    assert SPLITTER.split("   \n\t ") == ()


def test_the_split_is_deterministic_and_normalising() -> None:
    text = "  The gap is 3.6 eV.   It was measured.  "
    assert SPLITTER.split(text) == SPLITTER.split(text)
    assert SPLITTER.split(text) == ("The gap is 3.6 eV.", "It was measured.")
