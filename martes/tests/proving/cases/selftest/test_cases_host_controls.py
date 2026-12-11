"""Offline self-tests for F-36, SEC-R4-05 wildcard and the origins reading (plan S-13)."""

from __future__ import annotations

import pytest

from martes.llm.listen import ListenReport
from proving.cases.host_controls import (
    judge_f36,
    judge_listing_and_origins,
    judge_wildcard,
    read_origins,
)
from proving.cases.hostcheck import LISTING_CALL
from proving.cases.listeners import wildcard_bound

LOOPBACK = ListenReport(11434, ("127.0.0.1",), ())
WILD = ListenReport(11434, ("0.0.0.0",), ("0.0.0.0",))  # noqa: S104
NOTHING = ListenReport(11434, (), ())


@pytest.mark.parametrize(
    ("value", "classification", "acceptable"),
    [
        (None, "unset", True),
        ("", "unset", True),
        ("  ", "unset", True),
        ("http://localhost,https://127.0.0.1:3000,app://*", "default", True),
        ("http://[::1]", "default", True),
        ("*", "widened", False),
        ("https://example.org", "widened", False),
        ("http://localhost,https://evil.example", "widened", False),
        ("http://0.0.0.0", "default", True),
        ("garbage", "widened", False),
    ],
)
def test_origins_classification(value: str | None, classification: str, acceptable: bool) -> None:
    environ = {} if value is None else {"OLLAMA_ORIGINS": value}
    reading = read_origins(environ)
    assert reading.classification == classification and reading.acceptable is acceptable


def test_origins_reading_never_keeps_the_raw_value() -> None:
    reading = read_origins({"OLLAMA_ORIGINS": "https://secret-host.example"})
    assert "secret-host" not in repr(reading)
    assert reading.non_default_entries == 1 and reading.entries == 1


def test_f36_holds_on_loopback_and_default_origins() -> None:
    outcome = judge_f36(LOOPBACK, read_origins({}))
    assert outcome.status == "holds" and outcome.calls == (LISTING_CALL,)
    assert outcome.measures["origins_scope"] == "verifier_environment_only"
    assert outcome.measures["origins_daemon_process_unread"] is True


def test_f36_falsifiers() -> None:
    assert "non_loopback_listener" in judge_f36(WILD, read_origins({})).failures
    widened = judge_f36(LOOPBACK, read_origins({"OLLAMA_ORIGINS": "*"}))
    assert widened.status == "fails" and widened.failures == ("origins_widened",)
    assert "listing_unavailable" in judge_f36(None, read_origins({})).failures
    assert "no_listener_on_port" in judge_f36(NOTHING, read_origins({})).failures


def test_listing_and_origins_is_reusable_for_other_cases() -> None:
    outcome = judge_listing_and_origins("PT-11.b", LOOPBACK, read_origins({}))
    assert outcome.case_id == "PT-11.b" and outcome.status == "holds"


def test_wildcard_holds_only_when_reported_non_loopback() -> None:
    report = ListenReport(40123, ("0.0.0.0",), ("0.0.0.0",))  # noqa: S104
    outcome = judge_wildcard(report, 40123)
    assert outcome.status == "holds" and outcome.measures["answers_nothing"] is True


@pytest.mark.parametrize(
    ("report", "failure"),
    [
        (ListenReport(40123, ("127.0.0.1",), ()), "wildcard_not_reported_non_loopback"),
        (ListenReport(40123, (), ()), "wildcard_listener_not_seen"),
        (ListenReport(40999, ("0.0.0.0",), ("0.0.0.0",)), "listing_port_mismatch"),  # noqa: S104
    ],
)
def test_wildcard_falsifiers(report: ListenReport, failure: str) -> None:
    outcome = judge_wildcard(report, 40123)
    assert outcome.status == "fails" and failure in outcome.failures


def test_wildcard_without_a_listing_cannot_hold() -> None:
    outcome = judge_wildcard(None, 1)
    assert outcome.status == "fails" and "listing_unavailable" in outcome.failures


def test_wildcard_against_the_real_listing_reader_on_an_ephemeral_port() -> None:
    from proving.cases.hostcheck import read_host_listing

    with wildcard_bound() as port:
        report = read_host_listing(port)
    if report is None:
        pytest.skip("no listing tool on this host")
    outcome = judge_wildcard(report, port)
    assert outcome.status == "holds", outcome.failures
