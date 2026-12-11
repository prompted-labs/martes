"""Local-role identity checks and the bare-host listen check (S-06; T-4 checks 4, 7; SEC-R4-05).

The identity rules run in order -- entry exists, no remote fields, no remote name form, pinned
digest -- and a before/after comparison sees any change in digest or remote fields. The listen
parsers read netstat, lsof and ss listings; the live listing reads this host's real socket
table for listeners the test itself opens on ephemeral ports.
"""

from __future__ import annotations

import asyncio
import json
import socket

import pytest
from llm_support import EMBED_DIGEST, EMBED_TAG, synthetic_digest, tags_entry

from martes.llm.identity import (
    TagsUnreadable,
    check_local_entry,
    find_entry,
    identity_change,
    parse_tags,
)
from martes.llm.listen import listen_addresses, non_loopback, read_listen_addresses
from martes.llm.roles import ROLE_SPECS, RoleBinding

SUFFIXES = (":cloud", "-cloud")
BINDING = RoleBinding(ROLE_SPECS["embedding"], EMBED_TAG, EMBED_DIGEST, "site")


def _entries(*entries: dict[str, object]) -> bytes:
    return json.dumps({"models": list(entries)}).encode()


def test_llm_identity_accepts_the_pinned_local_entry() -> None:
    entry = find_entry(parse_tags(_entries(tags_entry(EMBED_TAG))), EMBED_TAG)
    assert entry is not None and not entry.is_remote
    assert check_local_entry(BINDING, entry, SUFFIXES) is None


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        (None, "tag_absent"),
        (tags_entry(EMBED_TAG, remote_model="x", remote_host="https://h.invalid"),
         "remote_field_present"),
        (tags_entry(EMBED_TAG, remote_host="https://h.invalid"), "remote_field_present"),
        (tags_entry(EMBED_TAG, remote_other={"k": "v"}), "remote_field_present"),
        (tags_entry(EMBED_TAG, digest=synthetic_digest("other")), "digest_mismatch"),
        (tags_entry(EMBED_TAG, digest=None), "digest_absent"),
    ],
)  # fmt: skip
def test_llm_identity_refusals(entry: dict[str, object] | None, reason: str) -> None:
    parsed = None if entry is None else parse_tags(_entries(entry))[0]
    assert check_local_entry(BINDING, parsed, SUFFIXES) == reason


def test_llm_identity_empty_remote_fields_are_absent() -> None:
    entry = parse_tags(_entries(tags_entry(EMBED_TAG, remote_model="", remote_host=None)))[0]
    assert check_local_entry(BINDING, entry, SUFFIXES) is None


def test_llm_identity_remote_name_listed_for_the_tag() -> None:
    entry = parse_tags(_entries({**tags_entry(EMBED_TAG), "model": "repointed-cloud"}))[0]
    assert check_local_entry(BINDING, entry, SUFFIXES) == "remote_name_form"


def test_llm_identity_before_after_change() -> None:
    before = parse_tags(_entries(tags_entry(EMBED_TAG)))[0]
    same = parse_tags(_entries(tags_entry(EMBED_TAG)))[0]
    moved = parse_tags(_entries(tags_entry(EMBED_TAG, digest=synthetic_digest("x"))))[0]
    remote = parse_tags(_entries(tags_entry(EMBED_TAG, remote_host="https://h.invalid")))[0]
    assert identity_change(before, same) is None
    assert identity_change(before, moved) == "digest_changed"
    assert identity_change(before, remote) == "remote_fields_changed"
    assert identity_change(before, None) == "tag_absent_after_call"


@pytest.mark.parametrize(
    "body", [b"not json", b'{"models": {}}', b'{"models": [{"name": 3}]}', b'{"models": [NaN]}']
)
def test_llm_identity_unreadable_lists(body: bytes) -> None:
    with pytest.raises(TagsUnreadable):
        parse_tags(body)


def test_llm_identity_ambiguous_entry() -> None:
    entries = parse_tags(_entries(tags_entry(EMBED_TAG), tags_entry(EMBED_TAG)))
    with pytest.raises(TagsUnreadable):
        find_entry(entries, EMBED_TAG)


# ---------------------------------------------------------------- listen parsers

NETSTAT = """Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.11434        *.*                    LISTEN
tcp6       0      0  ::1.11434              *.*                    LISTEN
tcp4       0      0  127.0.0.1.11434        127.0.0.1.50000        ESTABLISHED
tcp46      0      0  *.11434                *.*                    LISTEN
tcp4       0      0  192.168.1.5.8080       *.*                    LISTEN
"""
LSOF = "p100\nf3\nn127.0.0.1:11434\nf4\nn[::1]:11434\nf5\nn*:11434\n"
SS = """LISTEN 0 4096 127.0.0.1:11434 0.0.0.0:*
LISTEN 0 4096 [::]:11434 [::]:*
LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*
"""


def test_llm_listen_parsers() -> None:
    assert listen_addresses(NETSTAT, form="netstat", port=11434) == ("127.0.0.1", "::1", "*")
    assert listen_addresses(LSOF, form="lsof", port=11434) == ("127.0.0.1", "::1", "*")
    assert listen_addresses(SS, form="ss", port=11434) == ("127.0.0.1", "::")
    assert listen_addresses(NETSTAT, form="netstat", port=1) == ()


def test_llm_listen_non_loopback() -> None:
    assert non_loopback(("127.0.0.1", "127.8.9.1", "::1")) == ()
    listed = ("*", "0.0.0.0", "::", "10.0.0.1", "fe80::1", "junk")  # noqa: S104 - listed forms
    assert non_loopback(listed) == listed


def test_llm_listen_reads_a_loopback_listener() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        report = asyncio.run(read_listen_addresses(port))
    assert report is not None
    assert report.addresses == ("127.0.0.1",) and report.loopback_only


def test_llm_listen_sees_a_wildcard_listener() -> None:
    """A listener on every interface, open only while the listing runs; it accepts nothing."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("0.0.0.0", 0))  # noqa: S104 - the case under test
        listener.listen(0)
        port = listener.getsockname()[1]
        report = asyncio.run(read_listen_addresses(port))
    assert report is not None
    assert report.non_loopback and not report.loopback_only
