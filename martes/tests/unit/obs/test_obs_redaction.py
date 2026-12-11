"""Three-layer redaction: the exact-value registry, credential patterns, URL queries, headers."""

from __future__ import annotations

import uuid

import pytest

from martes.obs.redaction import REPLACEMENT, Redactor, SecretRegistry, UnknownSecretVariable
from martes.obs.schema import load_decision

# Test values are assembled at runtime: canaries, never real credentials.
CANARY = "canary-" + uuid.uuid4().hex
FAKE_TOKEN = "Zq8" + "x" * 29


def _redactor(**values: str) -> Redactor:
    registry = SecretRegistry()
    for variable, value in values.items():
        registry.register(variable, value)
    return Redactor(registry)


def test_registry_accepts_exactly_the_rule_set_variables() -> None:
    listed = set(load_decision("redaction")["values"]["exact_values"]["variables"])
    registry = SecretRegistry()
    assert registry.variables == listed
    with pytest.raises(UnknownSecretVariable):
        registry.register("MARTES_NOT_A_SECRET_VARIABLE", CANARY)


def test_registry_replaces_every_occurrence_and_reports_names_only() -> None:
    registry = SecretRegistry()
    registry.register("MARTES_MP_KEY", CANARY)
    text = f"a {CANARY} b {CANARY}"
    assert registry.redact(text) == f"a {REPLACEMENT} b {REPLACEMENT}"
    assert registry.registered_variables() == frozenset({"MARTES_MP_KEY"})
    assert CANARY not in repr(registry.registered_variables())


def test_registry_longest_value_first() -> None:
    registry = SecretRegistry()
    registry.register("MARTES_MP_KEY", "abcd")
    registry.register("MARTES_QDRANT_KEY", "abcdefgh")
    assert registry.redact("xabcdefghx") == f"x{REPLACEMENT}x"


def test_registry_empty_value_registers_nothing_and_replacement_clears() -> None:
    registry = SecretRegistry()
    registry.register("MARTES_MP_KEY", CANARY)
    registry.register("MARTES_MP_KEY", "")
    assert registry.registered_variables() == frozenset()
    assert registry.redact(CANARY) == CANARY


def test_registry_from_environment_reads_listed_variables_only() -> None:
    registry = SecretRegistry()
    registry.register_from_environment(
        {"MARTES_AUDIT_KEY": CANARY, "UNRELATED": "other-" + CANARY[::-1]}
    )
    assert registry.registered_variables() == frozenset({"MARTES_AUDIT_KEY"})
    assert registry.contains_value(f"x{CANARY}y")
    assert registry.contains_value(f"x{CANARY}y".encode())
    assert not registry.contains_value("other-" + CANARY[::-1])


@pytest.mark.parametrize(
    ("text", "must_not_survive"),
    [
        (f"Authorization: Bearer {FAKE_TOKEN}", FAKE_TOKEN),
        ("header basic " + "QWxhZGRpbjpvcGVuIHNlc2FtZQ==", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
        ("jwt eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 10, "eyJ" + "a" * 10),
        ("token pylf_v1_us_" + "k" * 20, "pylf_v1_us_"),
        ("api_key=" + FAKE_TOKEN, FAKE_TOKEN),
        ('"password": "' + FAKE_TOKEN + '"', FAKE_TOKEN),
        ("https://user:" + FAKE_TOKEN + "@host.example/path", FAKE_TOKEN),
        ("contact person@example.org now", "person@example.org"),
        ("GET https://host.example/v1/x?q=" + CANARY + "&page=2", CANARY),
        ("/api/search?mailto=" + CANARY, CANARY),
    ],
)
def test_text_layer_redacts_credential_shapes_and_query_values(
    text: str, must_not_survive: str
) -> None:
    out = Redactor(SecretRegistry()).text(text)
    assert must_not_survive not in out
    assert REPLACEMENT in out


def test_every_query_value_is_redacted_because_no_parameter_is_allowlisted() -> None:
    out = Redactor(SecretRegistry()).text("https://h.example/p?a=1&b=two#frag")
    assert out == f"https://h.example/p?a={REPLACEMENT}&b={REPLACEMENT}#frag"


def test_text_without_secrets_is_unchanged() -> None:
    redactor = Redactor(SecretRegistry())
    for text in ("stage_started", "/v1/chat/completions", "glm-5.3-flash:cloud", "basic idea"):
        assert redactor.text(text) == text
        assert not redactor.changes(text)


def test_attribute_layer_drops_denied_headers_and_redacts_values() -> None:
    redactor = _redactor(MARTES_MP_KEY=CANARY)
    out = redactor.attributes(
        {
            "Authorization": "anything",
            "x-api-key": CANARY,
            "http.request.header.cookie": "c",
            "http_request_header_api_key": "c",
            "note": f"value {CANARY}",
            "names": [CANARY, "ok"],
            "count": 3,
        }
    )
    assert out == {"note": f"value {REPLACEMENT}", "names": [REPLACEMENT, "ok"], "count": 3}


def test_header_denylist_matches_the_rule_set() -> None:
    redactor = Redactor(SecretRegistry())
    names = {
        name for rule in load_decision("redaction")["headers"] for name in rule.get("names", ())
    }
    assert names
    for name in names:
        assert redactor.is_denied_header(name)
        assert redactor.is_denied_header(name.upper())
        assert redactor.is_denied_header(f"http.request.header.{name}")
    assert not redactor.is_denied_header("content-type")
