"""The terminal finalizer and the render API's required retraction set (O-SEC1-5; F-ESC; I-14).

``finalize_terminal_text`` is the one function every paper-derived string the terminal prints
passes (``ask``, ``review show``). It is public so those surfaces use the renderer's own
finalizer rather than a second copy.

The escape sequences are removed **whole**. Removing only the ``ESC`` byte would leave an
``ESC[2J`` printing ``[2J``, and an OSC-8 hyperlink printing its URL as visible text; both are
planted below and the assertions are what fail if the whole sequence is not matched.

``render``'s ``retracted`` parameter has no default (I-14): every surface that renders a result
must pass the current retraction set, and the type checker reports a call that does not. The
runtime half is asserted here by inspecting the signature; the checker half is the
``mypy --strict`` evidence in the step report.
"""

from __future__ import annotations

import inspect

from martes.render import finalize_terminal_text, render


def test_a_clear_screen_sequence_is_removed_whole() -> None:
    assert finalize_terminal_text("before\x1b[2Jafter") == "beforeafter"


def test_an_osc_8_hyperlink_is_removed_whole() -> None:
    quoted = "\x1b]8;;https://evil.example/x\x1b\\click\x1b]8;;\x1b\\ here"
    assert finalize_terminal_text(quoted) == "click here"


def test_no_escape_byte_survives_any_sequence_shape() -> None:
    for quote in ("\x1b[2J", "\x1b[?25l", "\x1b]8;;u\x1b\\", "\x1b", "\x1bM"):
        assert "\x1b" not in finalize_terminal_text(quote), repr(quote)


def test_control_characters_go_and_newline_and_text_stay() -> None:
    assert finalize_terminal_text("a\x1b b\x00c\x7f") == "a bc"
    assert finalize_terminal_text("keep\nthis") == "keep\nthis"
    assert finalize_terminal_text("café α —") == "café α —"


def test_render_requires_the_retraction_set() -> None:
    parameter = inspect.signature(render).parameters["retracted"]
    assert parameter.default is inspect.Parameter.empty
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
