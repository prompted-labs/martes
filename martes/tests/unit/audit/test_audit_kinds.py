"""No row shape can hold a URL path, query value, header, body, file path or content (T-4)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from martes.audit import (
    PRODUCT_KINDS,
    AuditKey,
    AuditRowInvalid,
    AuditWriter,
    BoolField,
    EnumField,
    HostField,
    IntField,
    KindSpec,
    ModelTagField,
    StringField,
    read_rows,
)
from martes.state import Database, DataDirectory, prepare_data_directory

KEY_TEXT = "audit-key-for-unit-tests-0123456789"


@pytest.fixture
def directory(tmp_path: Path) -> DataDirectory:
    return prepare_data_directory(tmp_path / "data")


@pytest.fixture
def database(directory: DataDirectory) -> Iterator[Database]:
    db = Database.open(directory)
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def key() -> AuditKey:
    return AuditKey(KEY_TEXT)


@pytest.fixture
def writer(database: Database, key: AuditKey) -> AuditWriter:
    return AuditWriter(database, key)


# Values a hostile or careless caller might put in a "short identifier" field.
HOSTILE_TEXT = [
    "/api/chat",
    "api/embed?model=x",
    "https://host.example/path?token=abc",
    "host.example/path",
    "host.example?q=1",
    "Authorization: Bearer abc",
    "Bearer abcdef",
    "a b",
    "a\tb",
    "line one\nline two",
    "C:\\Users\\me\\file.txt",
    "../../etc/passwd",
    "key=value",
    "a&b",
    "user@host",
    "100%",
    "a#frag",
    "",
    "é",
    "x" * 300,
    "<html><body>content</body></html>",
]

VALID: dict[str, dict[str, Any]] = {
    "egress_denied": {
        "zone": "daemon",
        "host_or_endpoint_id": "ollama.com",
        "reason_code": "refused_address",
    },
    "model_identity_changed": {
        "role": "classifier",
        "model_tag": "deepseek-v4.1-flash:cloud",
        "reason_code": "digest_changed",
        "possible_disclosure": True,
        "payload_class": "fixture",
    },
    "protected_key_violation": {
        "config_key": "egress.blocklist",
        "layer": "scientist",
        "reason_code": "protected_key",
    },
    "request_refused": {
        "category": "refusal.dual_use",
        "rule_ids": "L1-HZ-001,L1-HZ-004",
        "keyed_hash": "a1" * 32,
    },
    "config_snapshot": {"config_hash": "b2" * 32},
    # The M2 helper-query kind (plan S-94; manifest C3): the closed three-key set, one row per
    # outbound helper call. ``provider`` is a closed enum, ``query_id`` martes-minted hex,
    # ``counts`` one integer.
    "helper_query": {"provider": "crossref", "query_id": "a" * 32, "counts": 3},
    # The M3 local-admission refusal (S08; design C-09 step 7; F-40): the closed pair only, no
    # path, no content, no title/abstract text. ``byte_length`` is the one fact about the
    # refused file the row may hold.
    "admission_refused": {"reason_code": "path_symlink", "byte_length": 0},
    # The M3 vocabulary-generation row (V7; round 3 §6.4): the publication and its term count.
    # Its ``row_hash`` is the run's ``vocabulary_digest``; no label or definition is expressible.
    "paper_vocabulary": {"publication_id": "pub_" + "a" * 32, "term_count": 4},
    # The M3 mapping-log row (V10; round 2 §4.2): one per appended ``term_mapping/1`` entry. Its
    # ``row_hash`` is ``mapping_digest``; ``target_ref`` is the audit-safe ``<kind>:<local>``
    # token (a unit's local is its graph-node digest), so no label or unit spelling is expressible.
    "term_mapping": {
        "term_id": "trm_" + "a" * 32,
        "target_kind": "property",
        "target_ref": "property:band_gap",
        "relation": "exact",
        "status": "exact_label",
        "entry_seq": 1,
    },
}


def test_the_product_registry_is_exactly_the_m0_m1_and_m2_kinds() -> None:
    assert set(PRODUCT_KINDS) == set(VALID)
    assert {n: [f for f, _ in s.fields] for n, s in PRODUCT_KINDS.items()} == {
        "egress_denied": ["zone", "host_or_endpoint_id", "reason_code"],
        "model_identity_changed": [
            "role", "model_tag", "reason_code", "possible_disclosure", "payload_class",
        ],
        "protected_key_violation": ["config_key", "layer", "reason_code"],
        "request_refused": ["category", "rule_ids", "keyed_hash"],
        "config_snapshot": ["config_hash"],
        "helper_query": ["provider", "query_id", "counts"],
        "admission_refused": ["reason_code", "byte_length"],
        "paper_vocabulary": ["publication_id", "term_count"],
        "term_mapping": [
            "term_id",
            "target_kind",
            "target_ref",
            "relation",
            "status",
            "entry_seq",
        ],
    }  # fmt: skip


def test_the_helper_query_row_is_exactly_the_three_closed_keys() -> None:
    # D6 / G1 amendment 2 §3: exactly one row per outbound call, and the query-specific key
    # set is exactly {provider, query_id, counts} — a fourth key (a term, a URL, anything)
    # is refused by the closed shape, and the query_id is the audit spec's own hex pin, so
    # the writer's value is checked, never trusted.
    (spec,) = [PRODUCT_KINDS["helper_query"]]
    assert [n for n, _ in spec.fields] == ["provider", "query_id", "counts"]
    provider = dict(spec.fields)["provider"]
    assert provider.check("brave") == "brave"
    assert provider.check("crossref") == "crossref"
    for refused in ("unpaywall", "materials-project", "api.search.brave.com", "Brave"):
        with pytest.raises(ValueError):  # noqa: PT011 - the field's own refusal
            provider.check(refused)
    query_id = dict(spec.fields)["query_id"]
    assert isinstance(query_id, StringField)
    assert query_id.max_length == 32
    assert query_id.check("0123456789abcdef0123456789abcdef") == (
        "0123456789abcdef0123456789abcdef"
    )
    for refused in ("short1", "g" * 32, "0123456789ABCDEF0123456789abcdef"):
        with pytest.raises(ValueError):  # noqa: PT011
            query_id.check(refused)
    counts = dict(spec.fields)["counts"]
    assert isinstance(counts, IntField)
    assert counts.check(0) == 0 and counts.check(20) == 20
    for numeric in (-1, 1.5, True, "3"):  # an int field refuses a bool too (strict int)
        with pytest.raises((TypeError, ValueError)):
            counts.check(numeric)


@pytest.mark.parametrize("kind", sorted(VALID))
def test_a_well_formed_row_of_each_kind_is_accepted(writer: AuditWriter, kind: str) -> None:
    row = writer.append(kind, run_id="run1", **VALID[kind])
    assert dict(row.fields) == VALID[kind]
    assert row.kind == kind


@pytest.mark.parametrize("kind", sorted(VALID))
@pytest.mark.parametrize("hostile", HOSTILE_TEXT)
def test_every_string_field_of_every_kind_refuses_hostile_text(
    writer: AuditWriter, key: AuditKey, kind: str, hostile: str
) -> None:
    for name, spec in PRODUCT_KINDS[kind].fields:
        if isinstance(spec, BoolField | EnumField):
            continue
        fields = {**VALID[kind], name: hostile}
        with pytest.raises(AuditRowInvalid) as excinfo:
            writer.append(kind, run_id="run1", **fields)
        assert excinfo.value.reason_code == "field_invalid"
        assert excinfo.value.field == name
        assert not hostile or hostile not in str(excinfo.value)  # never repeats the value
    assert read_rows(writer._db, key) == []  # noqa: SLF001 - nothing was chained


@pytest.mark.parametrize("extra", ["url", "path", "query", "header", "body", "file_path",
                                   "content", "text", "message", "ts"])  # fmt: skip
def test_a_field_outside_the_kinds_shape_is_refused(writer: AuditWriter, extra: str) -> None:
    with pytest.raises(AuditRowInvalid) as excinfo:
        writer.append("egress_denied", run_id="run1", **VALID["egress_denied"], **{extra: "x"})
    assert excinfo.value.reason_code == "field_unknown"


def test_a_missing_field_is_refused(writer: AuditWriter) -> None:
    fields = dict(VALID["egress_denied"])
    del fields["zone"]
    with pytest.raises(AuditRowInvalid) as excinfo:
        writer.append("egress_denied", run_id="run1", **fields)
    assert (excinfo.value.reason_code, excinfo.value.field) == ("field_missing", "zone")


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("possible_disclosure", "yes"),
        ("possible_disclosure", 1),
        ("payload_class", "request_text"),
        ("payload_class", ""),
        ("model_tag", "Deepseek"),
        ("model_tag", "library/model:tag"),  # namespaced names are refused: no slash at all
        ("model_tag", "/abs/path"),
        ("model_tag", "x" * 201),
    ],
)
def test_typed_fields_refuse_the_wrong_type_or_value(
    writer: AuditWriter, name: str, value: object
) -> None:
    with pytest.raises(AuditRowInvalid):
        fields = {**VALID["model_identity_changed"], name: value}
        writer.append("model_identity_changed", run_id="run1", **fields)


@pytest.mark.parametrize(
    "host",
    ["169.254.169.254", "::1", "2001:db8::1", "::ffff:10.0.0.1", "localhost", "ollama_daemon",
     "a.b-c.example", "daemon"],
)  # fmt: skip
def test_host_field_accepts_hosts_ip_literals_and_endpoint_ids(host: str) -> None:
    assert HostField().check(host) == host


@pytest.mark.parametrize(
    "host",
    ["Host.Example", "host:8080", "[::1]", "fe80::1%eth0", "host..example", "-host", "host-",
     "user:pw@host", "http://host", "host/", "1.2.3.4/32", "::1/128", "g::1"],
)  # fmt: skip
def test_host_field_refuses_urls_ports_userinfo_and_malformed_literals(host: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - the field's own refusal; the writer wraps it
        HostField().check(host)


def test_model_tag_accepts_the_pinned_style_of_ollama_names() -> None:
    for tag in ("glm-5.3-flash:cloud", "embeddinggemma-2", "model:latest", "m.n-o_p:q4_0"):
        assert ModelTagField().check(tag) == tag


def test_field_types_enforce_their_own_limits() -> None:
    assert IntField(minimum=0, maximum=10).check(10) == 10
    for bad in (-1, 11, True, 1.5, "1"):
        with pytest.raises((TypeError, ValueError)):
            IntField(minimum=0, maximum=10).check(bad)
    with pytest.raises(ValueError):  # noqa: PT011
        StringField(r"[a-z]+", max_length=1000)
    with pytest.raises(ValueError):  # noqa: PT011
        EnumField(("Not Snake",))
    assert StringField(r"[a-z]+", max_length=3).check("abc") == "abc"
    with pytest.raises(ValueError):  # noqa: PT011
        StringField(r"[a-z]+", max_length=3).check("abcd")


def test_even_a_permissive_pattern_cannot_admit_path_or_query_characters() -> None:
    anything = StringField(r".+", max_length=64)
    for value in ("a/b", "a\\b", "a?b", "a=b", "a b", "a\nb", "a#b", "a&b", "a@b", "a%b"):
        with pytest.raises(ValueError):  # noqa: PT011
            anything.check(value)
    assert anything.check("sha256:abc.def-ghi_jkl") == "sha256:abc.def-ghi_jkl"


@pytest.mark.parametrize(
    "build",
    [
        lambda: KindSpec.of("Bad Name", x=BoolField()),
        lambda: KindSpec.of("ok_name"),  # no fields
        lambda: KindSpec.of("ok_name", ts=BoolField()),  # reserved envelope field
        lambda: KindSpec.of("ok_name", run_id=BoolField()),
        lambda: KindSpec.of("ok_name", Bad=BoolField()),
        lambda: KindSpec.of("x" * 70, a=BoolField()),
        lambda: KindSpec("dup", (("a", BoolField()), ("a", BoolField()))),
        lambda: KindSpec.of("ok_name", **{f"f{i}": BoolField() for i in range(17)}),  # type: ignore[arg-type]
    ],
)
def test_a_kind_spec_must_be_a_closed_snake_case_shape(build: Any) -> None:
    from martes.audit import AuditKindRefused

    with pytest.raises(AuditKindRefused):
        build()


def test_the_run_id_is_checked_and_defaults_to_the_current_run(writer: AuditWriter) -> None:
    from martes.obs import run_scope

    with pytest.raises(AuditRowInvalid) as excinfo:
        writer.append("egress_denied", **VALID["egress_denied"])  # no run, no run scope
    assert excinfo.value.field == "run_id"
    for bad in ("Run1", "run 1", "", "a" * 65, "run/1"):
        with pytest.raises(AuditRowInvalid):
            writer.append("egress_denied", run_id=bad, **VALID["egress_denied"])
    with run_scope("scoped1"):
        assert writer.append("egress_denied", **VALID["egress_denied"]).run_id == "scoped1"


@pytest.mark.parametrize(
    "config_key",
    [
        "env.OLLAMA_HOST",
        "env.ollama_host",
        "env.OPENAI_API_KEY",
        "env.A",
        "env." + "A" * 64,
        "daemon.endpoint",
    ],
)
def test_config_key_accepts_an_environment_variable_name_and_config_keys(
    writer: AuditWriter, config_key: str
) -> None:
    row = writer.append(
        "protected_key_violation",
        run_id="run1",
        config_key=config_key,
        layer="environment",
        reason_code="env_refused",
    )
    assert row.fields["config_key"] == config_key


@pytest.mark.parametrize(
    "config_key",
    [
        "env.",
        "env.1VAR",
        "env.A" + "A" * 64,  # over the 64-character bound
        "env.OLLAMA_HOST=x",  # a value
        "env.OLLAMA HOST",
        "env.OLLAMA_HOST.EXTRA",
        "ENV.OLLAMA_HOST",
        "OLLAMA_HOST",
        "env/OLLAMA_HOST",
        "env.OLLAMA_HOST\n",
    ],
)
def test_config_key_refuses_everything_else(writer: AuditWriter, config_key: str) -> None:
    with pytest.raises(AuditRowInvalid) as excinfo:
        writer.append(
            "protected_key_violation",
            run_id="run1",
            config_key=config_key,
            layer="environment",
            reason_code="env_refused",
        )
    assert excinfo.value.field == "config_key"
