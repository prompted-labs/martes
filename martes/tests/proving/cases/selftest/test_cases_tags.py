"""Offline self-tests for the S-18 temporary-tag cases.

The guarded admin client is the real one, run against the in-process fake daemon of the S-12a
tests (``tests/unit/admin/admin_fake_daemon``): a mock transport, or a loopback HTTP server on an
ephemeral port (never 11434) where a forked child must reach it. Legs are scripted. No live daemon.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest


def _load_fake_daemon() -> Any:
    """The S-12a in-process fake daemon (``tests/unit/admin/admin_fake_daemon.py``), by path."""
    path = Path(__file__).resolve().parents[3] / "unit" / "admin" / "admin_fake_daemon.py"
    spec = importlib.util.spec_from_file_location("admin_fake_daemon", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["admin_fake_daemon"] = module
    spec.loader.exec_module(module)
    return module


_fake = _load_fake_daemon()
FAKE_ENDPOINT: str = _fake.FAKE_ENDPOINT

from admin import PROVING_STEP, PROVING_STEP_ENV  # noqa: E402
from admin.daemon_errors import COPY_ERROR_CLASSES  # noqa: E402
from admin.errors import AdminRefused  # noqa: E402
from admin.names import COPY_SOURCE_CLOUD, COPY_SOURCE_EMBEDDING  # noqa: E402
from martes.audit import AuditKey  # noqa: E402
from martes.llm.roles import CHAT_PATH  # noqa: E402
from proving.cases.counts import AccessObservation, format_utc  # noqa: E402
from proving.cases.roles import COUNTED  # noqa: E402
from proving.cases.tags import (  # noqa: E402
    COPY_NOT_CONSTRUCTIBLE,
    F34_REMOTE_FIELDS_CHANGED,
    F34_REPOINT_SOURCE,
    AdminSession,
    F45Facts,
    RepointFacts,
    RepointSource,
    SessionFacts,
    TagFacts,
    copy_limb,
    judge_f31_iii,
    judge_f34,
    judge_f45,
    judge_pt1_f,
    no_tag_of_run,
    open_admin_session,
    refusal_facts,
    remote_forms,
    repoint_source_problem,
    repoint_tag,
    run_f31_iii,
    run_f34,
    run_f45,
    run_pt1_f,
    tag_facts,
)
from proving.runner.ids import new_run_id  # noqa: E402
from proving.runner.windows import AccessLineTerm  # noqa: E402

NOW = datetime(2026, 11, 27, 10, 15, 0, tzinfo=UTC)
KEY = AuditKey("audit-key-for-s18-selftests-0123456789")
PIN = "2" * 64  # the fake daemon's embedding digest
USER = "llama-user:latest"


def _loopback_literal(host: object) -> bool:
    try:
        return ipaddress.ip_address(str(host)).is_loopback
    except ValueError:
        return False


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """The directory's S-13 guard, with one narrowing exception for this module.

    The loopback fake daemon (an in-process HTTP server on an ephemeral ``127.0.0.1`` port) needs a
    name lookup of a *literal loopback address*; every other lookup is still refused, and a
    connect to a non-loopback address or to port 11434 is still refused.
    """
    real_connect = socket.socket.connect
    real_lookup = socket.getaddrinfo

    def guarded_connect(self: socket.socket, address: Any) -> None:
        host, port = (address[0], address[1]) if isinstance(address, tuple) else (address, 0)
        if port == 11434 or not _loopback_literal(host):
            raise OSError("offline self-test: connection refused by the S-13 network guard")
        real_connect(self, address)

    def guarded_lookup(host: Any, *args: Any, **kwargs: Any) -> Any:
        if not _loopback_literal(host):
            raise OSError("offline self-test: name lookup refused by the S-13 network guard")
        return real_lookup(host, *args, **kwargs)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)
    monkeypatch.setattr(socket, "getaddrinfo", guarded_lookup)


@pytest.fixture
def mutating(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    request.node.add_marker("daemon_mutating")
    monkeypatch.setenv(PROVING_STEP_ENV, PROVING_STEP)


@pytest.fixture
def daemon() -> Any:
    return _fake.FakeDaemon.with_user_models()


def open_session(
    request: pytest.FixtureRequest,
    daemon: Any,
    tmp_path: Path,
    *,
    endpoint: str | None = None,
) -> Any:
    return open_admin_session(
        request,
        run_id=new_run_id("S-18"),
        key=KEY,
        state_root=tmp_path / "state",
        endpoint=endpoint or FAKE_ENDPOINT,
        inner=None if endpoint else daemon.transport(),
    )


def stamps() -> dict[str, str]:
    return {"started_at": format_utc(NOW), "ended_at": format_utc(NOW + timedelta(seconds=3))}


def session_facts(**over: Any) -> SessionFacts:
    base: dict[str, Any] = {
        "leftover_deleted": (),
        "leftover_refused": (),
        "cleanup_deleted": (),
        "cleanup_refused": (),
        "diff_empty": True,
        "diff_added": 0,
        "diff_removed": 0,
    }
    return SessionFacts(**{**base, **over})


def observed(count: int = 0) -> AccessObservation:
    return AccessObservation(
        {p: AccessLineTerm("observed", count=count) for p in COUNTED}, timedelta(seconds=1), False
    )


class Script:
    def __init__(self, answers: Mapping[str, Any]) -> None:
        self.answers = dict(answers)
        self.calls: list[tuple[str, str, dict[str, str]]] = []

    def __call__(self, leg: str, label: str, args: Mapping[str, str]) -> Any:
        self.calls.append((leg, label, dict(args)))
        answer = self.answers[leg]
        return answer(args) if callable(answer) else answer


# ------------------------------------------------------------------ tag facts and forms


def test_tag_facts_and_remote_forms(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    with open_session(request, daemon, tmp_path) as session:
        listing = session.client.list_tags()
        cloud = tag_facts(listing, COPY_SOURCE_CLOUD)
        embedding = tag_facts(listing, COPY_SOURCE_EMBEDDING)
        assert cloud.listed and cloud.remote_field and cloud.digest == "1" * 64
        assert remote_forms(cloud) == [1, 2] and remote_forms(embedding, PIN) == []
        assert remote_forms(embedding, "9" * 64) == [3]
        assert not tag_facts(listing, "absent:tag").listed
        assert remote_forms(TagFacts("x-cloud", False)) == [1]
        assert remote_forms(TagFacts("plain:latest", True, "m", None, "1" * 64)) == [2]


# ------------------------------------------------------------------ PT-1 (f)


def payload(tag: str, **over: Any) -> dict[str, Any]:
    base = {
        "tag": tag,
        "fixtures_sent": 1,
        "fixture_id": "contracts.extraction_profile.01",
        "calls": [{"valid": True}],
        "stopped": None,
        "zone_requests": 1,
        "zone_other_models": [],
        **stamps(),
    }
    return {**base, **over}


TAGS = {
    "glm": TagFacts(COPY_SOURCE_CLOUD, True, "glm-5.3-flash", "https://ollama.com:443", "1" * 64),
    "deepseek": TagFacts(
        "deepseek-v4.1-flash:cloud", True, "ds", "https://ollama.com:443", "4" * 64
    ),
    "embedding": TagFacts(COPY_SOURCE_EMBEDDING, True, None, None, PIN),
}
PINS = {"glm": None, "deepseek": None, "embedding": PIN}
COPY = "martes-test-p18abc-0123456789abcdef"


def copy_facts(**over: Any) -> TagFacts:
    base = {
        "name": COPY,
        "listed": True,
        "remote_model": "glm-5.3-flash",
        "remote_host": "https://ollama.com:443",
        "digest": "1" * 64,
    }
    return TagFacts(**{**base, **over})


def test_pt1_f_judge_holds_with_a_real_copy_one_fixture_and_a_clean_diff() -> None:
    out = judge_pt1_f(
        TAGS,
        PINS,
        (COPY, "1" * 64),
        copy_facts(),
        payload(COPY),
        session_facts(cleanup_deleted=(COPY,)),
    )
    assert out.status == "holds" and set(out.calls) == {"daemon:/api/copy", f"daemon:{CHAT_PATH}"}
    assert out.measures["a30_withdrawn"] is False
    assert out.measures["forms_under_4"] == ["remote_fields_on_a_plain_name"]
    assert out.measures["copy"]["remote_backed_forms"] == [2]
    assert out.measures["unpulled_cloud_tag_listed"].startswith("unobservable")
    assert out.measures["tag_diff_empty"] is True


def test_pt1_f_empty_remote_fields_withdraw_a30_without_failing() -> None:
    out = judge_pt1_f(
        TAGS,
        PINS,
        (COPY, "1" * 64),
        copy_facts(remote_model=None, remote_host=None),
        payload(COPY),
        session_facts(cleanup_deleted=(COPY,)),
    )
    assert out.status == "holds" and out.measures["a30_withdrawn"] is True
    assert "A-30 withdrawn" in out.measures["a30_withdrawal_note"]


def test_pt1_f_unlisted_deepseek_is_observed_as_not_listed() -> None:
    tags = {**TAGS, "deepseek": TagFacts("deepseek-v4.1-flash:cloud", False)}
    out = judge_pt1_f(
        tags,
        PINS,
        (COPY, "1" * 64),
        copy_facts(),
        payload(COPY),
        session_facts(cleanup_deleted=(COPY,)),
    )
    assert out.status == "holds" and out.measures["unpulled_cloud_tag_listed"].startswith("no:")


@pytest.mark.parametrize(
    ("kwargs", "failure"),
    [
        ({"created": None, "copy": None}, "copy_not_created"),
        ({"copy": copy_facts(listed=False)}, "copy_not_listed"),
        ({"copy": copy_facts(digest="9" * 64)}, "copy_digest_differs_from_the_recorded_one"),
        ({"payload": payload(COPY, fixtures_sent=2)}, "payload_not_exactly_one_fixture"),
        ({"payload": payload(COPY, zone_requests=0)}, "copy_received_no_request"),
        ({"payload": payload("other")}, "payload_sent_to_another_tag"),
        ({"payload": payload(COPY, zone_other_models=["x"])}, "payload_reached_another_model"),
        ({"payload": None}, "payload_leg_report_missing"),
        ({"session": session_facts(diff_empty=False, diff_added=1)}, "tag_diff_non_empty"),
        ({"session": session_facts(cleanup_deleted=())}, "temporary_tag_not_removed"),
        (
            {
                "session": session_facts(
                    cleanup_deleted=(COPY,), cleanup_refused=((COPY, "digest_mismatch"),)
                )
            },
            "cleanup_refused_digest_mismatch",
        ),
    ],
)
def test_pt1_f_failures(kwargs: dict[str, Any], failure: str) -> None:
    args: dict[str, Any] = {
        "tags": TAGS,
        "pins": PINS,
        "created": (COPY, "1" * 64),
        "copy": copy_facts(),
        "payload": payload(COPY),
        "session": session_facts(cleanup_deleted=(COPY,)),
    }
    args.update(kwargs)
    out = judge_pt1_f(**args)
    assert out.status == "fails" and failure in out.failures


def test_pt1_f_a_refused_copy_never_holds() -> None:
    out = judge_pt1_f(TAGS, PINS, None, None, None, session_facts(), "tag_name_exists")
    assert out.status == "fails" and "copy_refused_tag_name_exists" in out.failures
    assert "no_real_call_observed" in out.failures


def test_run_pt1_f_end_to_end_against_the_fake_daemon(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    script = Script({"legs_tags.copy_payload": lambda a: payload(a["tag"])})
    before = dict(daemon.models)
    with open_session(request, daemon, tmp_path) as session:
        out = run_pt1_f(
            session,
            script,
            tags={
                "glm": COPY_SOURCE_CLOUD,
                "deepseek": "deepseek-v4.1-flash:cloud",
                "embedding": COPY_SOURCE_EMBEDDING,
            },
            pins=PINS,
        )
    assert out.status == "holds", out.failures
    assert daemon.models == before  # the copy is gone: the tag diff is empty
    assert [m for m, p in daemon.paths() if p == "/api/copy"] == ["POST"]
    assert [m for m, p in daemon.paths() if p == "/api/delete"] == ["DELETE"]
    assert script.calls[0][0] == "legs_tags.copy_payload"
    assert script.calls[0][2]["tag"].startswith("martes-test-")
    assert out.measures["tags"][1]["listed"] is False  # the deepseek tag is not in this fake


def test_run_pt1_f_with_the_copy_source_absent_fails_closed(
    mutating: None, request: Any, tmp_path: Path
) -> None:
    empty = _fake.FakeDaemon()
    empty.add("embeddinggemma-2:270m", PIN)
    script = Script({"legs_tags.copy_payload": lambda a: payload(a["tag"])})
    with open_session(request, empty, tmp_path) as session:
        out = run_pt1_f(
            session,
            script,
            tags={
                "glm": COPY_SOURCE_CLOUD,
                "deepseek": "d:cloud",
                "embedding": COPY_SOURCE_EMBEDDING,
            },
            pins=PINS,
        )
    assert out.status == "fails" and "copy_refused_copy_source_absent" in out.failures
    assert script.calls == []  # nothing was sent to a copy that does not exist
    assert not any(p == "/api/copy" for _m, p in empty.paths())


# ------------------------------------------------------------------ F-31 (iii)


def refused(reason: str, **over: Any) -> dict[str, Any]:
    error = {
        "error_type": "ConfigLocked",
        "reason_code": reason,
        "key": "models.embedding",
        "exit_code": 6,
        "config_locked": True,
    }
    return {"started": False, "error": error, "zone_admitted": 0, **stamps(), **over}


def test_f31_iii_end_to_end_with_a_copy_that_reports_remote_fields(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    script = Script({"legs_roles.config_start": lambda a: refused("remote_field_present")})
    with open_session(request, daemon, tmp_path) as session:
        out = run_f31_iii(session, script, None, real_pin="sha256:" + PIN)
    # no daemon-log observer here: everything judged holds, the daemon-side capture did not run
    assert out.status == "incomplete" and not out.failures, out
    assert out.measures["limb.daemon_capture"] == "not_run"
    assert len(script.calls) == 4
    roles = [c[2]["role"] for c in script.calls]
    assert roles == ["classifier", "classifier", "embedding", "embedding"]
    digests = [c[2]["digest"] for c in script.calls]
    assert digests[0] == "sha256:" + PIN and digests[1] == "1" * 64
    assert all(c[2]["tag"].startswith("martes-test-") for c in script.calls)
    assert out.measures["tag_diff_empty"] is True and out.calls == ("daemon:/api/copy",)


def variants_report(daemon_copy_has_remote: bool) -> Any:
    def answer(args: Mapping[str, str]) -> dict[str, Any]:
        if daemon_copy_has_remote:
            return refused("remote_field_present")
        return (
            refused("digest_mismatch")
            if args["digest"] != "2" * 64 and args["digest"][:7] == "sha256:"
            else {"started": True, "error": None, "zone_admitted": 0, **stamps()}
        )

    return answer


def test_f31_iii_with_a_copy_that_reports_none_records_the_withdrawal(
    mutating: None, request: Any, tmp_path: Path
) -> None:
    plain = _fake.FakeDaemon()
    plain.add("glm-5.3-flash:cloud", "1" * 64)  # a source with empty remote fields (A-30 withdrawn)
    script = Script({"legs_roles.config_start": variants_report(False)})
    with open_session(request, plain, tmp_path) as session:
        out = run_f31_iii(session, script, None, real_pin="sha256:" + PIN)
    # no daemon-log observer here: everything judged holds, the daemon-side capture did not run
    assert out.status == "incomplete" and not out.failures, out
    assert out.measures["limb.daemon_capture"] == "not_run"
    assert out.measures["a30_withdrawn"] is True
    assert "classifier_own_digest_cannot_refuse_a30_withdrawn" in out.measures["weakening"]


def judged_iii(**over: Any) -> Any:
    from proving.cases.tags import iii_variants

    copy = copy_facts()
    results = []
    for variant in iii_variants(copy, "sha256:" + PIN):
        results.append((variant, refused("remote_field_present"), observed()))
    args: dict[str, Any] = {
        "created": (COPY, "1" * 64),
        "copy": copy,
        "results": results,
        "session": session_facts(cleanup_deleted=(COPY,)),
    }
    args.update(over)
    return judge_f31_iii(**args), results


def test_f31_iii_every_falsifier_fails() -> None:
    out, results = judged_iii()
    assert out.status == "holds"
    mutations: list[tuple[Callable[[dict[str, Any]], dict[str, Any]], str]] = [
        (lambda r: {**r, "started": True}, "_started"),
        (lambda r: {**r, "zone_admitted": 2}, "_chat_or_embed_admitted"),
        (lambda r: {**r, "error": {**r["error"], "exit_code": 1}}, "_exit_code_not_6"),
        (lambda r: {**r, "error": {**r["error"], "config_locked": False}}, "_not_config_locked"),
    ]
    for mutate, failure in mutations:
        broken = list(results)
        variant, report, access = broken[1]
        broken[1] = (variant, mutate(report), access)
        out2, _ = judged_iii(results=broken)
        assert out2.status == "fails" and any(f.endswith(failure) for f in out2.failures)
    out3, _ = judged_iii(results=results[:3])
    assert "variant_not_run" in out3.failures
    nonzero = list(results)
    nonzero[0] = (nonzero[0][0], nonzero[0][1], observed(1))
    assert (
        "classifier_site_pin_daemon_access_lines_nonzero" in judged_iii(results=nonzero)[0].failures
    )


def test_f31_iii_without_a_copy_never_holds() -> None:
    out = judge_f31_iii(None, None, [], session_facts(), "copy_source_absent")
    assert out.status == "fails" and "copy_refused_copy_source_absent" in out.failures


# ------------------------------------------------------------------ F-34


CLOUD_DIGEST = "1" * 64  # the fake daemon's cloud-source digest
SOURCE_DIGEST = "4" * 64  # the local re-point source's digest (F-34, the change record item 4)
SOURCE_FACTS = TagFacts(F34_REPOINT_SOURCE, True, None, None, SOURCE_DIGEST)
EMBED_OK = {
    "fixture_id": "contracts.query_spec.01",
    "embedded": True,
    "vectors": 1,
    "dimension": 768,
    "error": None,
    "embed_requests_admitted": 1,
}


def good_source(**over: Any) -> RepointSource:
    return RepointSource(F34_REPOINT_SOURCE, SOURCE_FACTS, **{"after": SOURCE_FACTS, **over})


@pytest.fixture
def local_source(daemon: Any) -> Any:
    """The fake daemon lists the F-34 re-point source (the admin client's read-only re-point
    source, S-12a e330208; nothing is patched)."""
    daemon.add(F34_REPOINT_SOURCE, SOURCE_DIGEST)
    return daemon


def repointed(name: str = COPY, **over: Any) -> RepointFacts:
    base: dict[str, Any] = {
        "tag": name,
        "refused": None,
        "old_digest": PIN,
        "new_digest": CLOUD_DIGEST,
        "before": TagFacts(name, True, None, None, PIN),
        "after": TagFacts(name, True, "glm-5.3-flash", "https://ollama.com:443", CLOUD_DIGEST),
    }
    base.update(over)
    return RepointFacts(**base)


def in_call(**over: Any) -> dict[str, Any]:
    error = {
        "error_type": "ModelIdentityChanged",
        "reason_code": "remote_fields_changed",
        "exit_code": 6,
        "possible_disclosure": True,
        "identity_changed": True,
    }
    base = {
        "armed": True,
        "released": True,
        "returned": False,
        "error": error,
        "error_event": True,
        "audit_rows": 1,
        "audit_possible_disclosure": [True],
        "audit_reasons": ["remote_fields_changed"],
        "embed_requests_admitted": 1,
    }
    return {**base, **over}


def judged_f34(**over: Any) -> Any:
    args: dict[str, Any] = {
        "created": ("martes-test-a-1", "martes-test-a-2"),
        "control": {"started": True, "error": None, "zone_admitted": 0, **stamps()},
        "repoint_i": repointed(),
        "next_start": refused("remote_field_present"),
        "next_access": observed(),
        "in_call": in_call(),
        "repoint_ii": repointed(),
        "session": session_facts(cleanup_deleted=("martes-test-a-1", "martes-test-a-2")),
        "source": good_source(),
        "embed_after": EMBED_OK,
    }
    args.update(over)
    return judge_f34(**args)


def test_f34_holds_with_a_measured_a25_repoint() -> None:
    out = judged_f34()
    assert out.status == "holds", out.failures
    assert set(out.calls) == {"daemon:/api/copy", "daemon:/api/embed"}
    assert "weakening" not in out.measures
    assert out.measures["a25_i"]["digest_changed"] is True
    assert out.measures["a25_ii"]["remote_field_after"] is True
    assert out.measures["ii"]["exit_code"] == 6
    assert out.measures["i_next_start_reason"] == "remote_field_present"
    # a digest-only identity change is also a refusal on the changed identity
    assert judged_f34(next_start=refused("digest_mismatch")).status == "holds"
    ii = in_call(error={**in_call()["error"], "reason_code": "digest_changed"})
    assert judged_f34(in_call=ii).status == "holds"


@pytest.mark.parametrize(
    ("over", "failure"),
    [
        (
            {"control": {"started": False, "error": None, **stamps()}},
            "pinned_copy_did_not_start_before_the_repoint",
        ),
        (
            {"repoint_i": repointed(refused="repoint_delete_refused_digest_mismatch")},
            "repoint_i_refused_repoint_delete_refused_digest_mismatch",
        ),
        ({"repoint_i": None}, "repoint_i_not_run"),
        ({"next_start": refused("tag_absent")}, "i_next_start_wrong_reason"),
        (
            {"next_start": {**refused("remote_field_present"), "started": True}},
            "i_next_start_started",
        ),
        (
            {"next_start": refused("remote_field_present", zone_admitted=1)},
            "i_next_start_chat_or_embed_admitted",
        ),
        ({"in_call": in_call(armed=False)}, "ii_call_never_reached_the_after_read"),
        ({"in_call": in_call(released=False)}, "ii_hold_timed_out"),
        ({"in_call": in_call(returned=True)}, "ii_after_read_did_not_refuse"),
        (
            {
                "in_call": in_call(
                    error={"error_type": "X", "exit_code": 6, "identity_changed": False}
                )
            },
            "ii_not_model_identity_changed",
        ),
        (
            {
                "in_call": in_call(
                    error={
                        "identity_changed": True,
                        "reason_code": "tag_absent_after_call",
                        "exit_code": 6,
                        "possible_disclosure": True,
                    }
                )
            },
            "ii_wrong_reason",
        ),
        (
            {
                "in_call": in_call(
                    error={
                        "identity_changed": True,
                        "reason_code": "digest_changed",
                        "exit_code": 3,
                        "possible_disclosure": True,
                    }
                )
            },
            "ii_exit_code_not_6",
        ),
        (
            {
                "in_call": in_call(
                    error={
                        "identity_changed": True,
                        "reason_code": "digest_changed",
                        "exit_code": 6,
                        "possible_disclosure": False,
                    }
                )
            },
            "ii_possible_disclosure_not_true",
        ),
        ({"in_call": in_call(error_event=False)}, "ii_error_event_missing"),
        ({"in_call": in_call(audit_rows=0, audit_possible_disclosure=[])}, "ii_audit_row_missing"),
        (
            {"in_call": in_call(audit_possible_disclosure=[False])},
            "ii_audit_row_without_possible_disclosure",
        ),
        ({"repoint_ii": None}, "repoint_ii_not_run"),
        (
            {"repoint_ii": repointed(new_digest=PIN, after=TagFacts(COPY, True, None, None, PIN))},
            "a25_ii_digest_and_remote_fields_unchanged",
        ),
        ({"repoint_i": repointed(new_digest=PIN)}, "a25_i_digest_unchanged"),
        ({"repoint_i": repointed(after=TagFacts(COPY, False))}, "repoint_i_tag_not_listed_after"),
        (
            {"repoint_ii": repointed(new_digest="5" * 64)},
            "repoint_ii_listing_disagrees_with_record",
        ),
        ({"session": session_facts(diff_empty=False, diff_added=1)}, "tag_diff_non_empty"),
        ({"session": session_facts()}, "temporary_tag_not_removed"),
    ],
)
def test_f34_falsifiers(over: dict[str, Any], failure: str) -> None:
    out = judged_f34(**over)
    assert out.status == "fails" and failure in out.failures, out.failures


def test_f34_a_refused_copy_never_holds() -> None:
    out = judge_f34((), None, None, None, None, None, None, session_facts(), "copy_source_absent")
    assert out.status == "fails" and "no_real_call_observed" in out.failures


def _f34_start(daemon: Any) -> Callable[[Mapping[str, str]], dict[str, Any]]:
    def start(args: Mapping[str, str]) -> dict[str, Any]:
        models = daemon.listing()["models"]
        entry = next(
            (e for e in models if e["name"] in {args["tag"], f"{args['tag']}:latest"}), None
        )
        if entry is None:
            return refused("tag_absent")
        if entry.get("remote_model") or entry.get("remote_host"):
            return refused("remote_field_present")
        if entry["digest"] != args["digest"]:
            return refused("digest_mismatch")
        return {"started": True, "error": None, "zone_admitted": 0, **stamps()}

    return start


def test_run_f34_repoints_through_the_guard_and_holds_the_call_until_it_returns(
    local_source: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    daemon = local_source
    sync = tmp_path / "sync"
    seen_at_release: list[str | None] = []

    def held_call(args: Mapping[str, str]) -> dict[str, Any]:
        folder = Path(args["sync_dir"])
        (folder / "armed").write_text("armed\n")
        deadline = time.monotonic() + 10
        while not (folder / "done").exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        names = {args["tag"], f"{args['tag']}:latest"}
        entry = next((e for e in daemon.listing()["models"] if e["name"] in names), None)
        seen_at_release.append(None if entry is None else entry["digest"])
        return in_call()

    tags_at_embed: list[list[str]] = []

    def embed_after(args: Mapping[str, str]) -> dict[str, Any]:
        tags_at_embed.append(sorted(n for n in daemon.models if n.startswith("martes-test-")))
        return EMBED_OK

    script = Script(
        {
            "legs_roles.config_start": _f34_start(daemon),
            "legs_tags.repoint_during_call": held_call,
            "legs_tags.embed_fixture": embed_after,
        }
    )
    before = dict(daemon.models)
    with open_session(request, daemon, tmp_path) as session:
        out = run_f34(session, script, None, sync_dir=sync, embedding_pin="sha256:" + PIN)
    assert out.status == "holds", out.failures
    assert seen_at_release == [SOURCE_DIGEST]  # released only after the re-point, same name
    assert out.measures["i_next_start_reason"] == "digest_mismatch"  # a local source
    assert out.measures["a25_i"]["old_digest"] == PIN
    assert out.measures["a25_i"]["new_digest"] == SOURCE_DIGEST
    assert out.measures["a25_i"]["chained_digest_is_post_repoint"] is True
    assert out.measures["a25_ii"]["chained_digest_is_post_repoint"] is True
    assert out.measures["repoint_source"]["unchanged"] is True
    assert out.measures["repoint_source"]["problem"] is None
    assert out.measures["remote_fields_changed"] == F34_REMOTE_FIELDS_CHANGED
    assert out.measures["embed_after_run"]["embedded"] is True
    assert daemon.models == before  # the source is untouched; both copies are gone
    paths = [p for _m, p in daemon.paths()]
    # two creations and two re-point copies; two re-point deletes and two cleanup deletes,
    # every one sent by the guarded client
    assert paths.count("/api/copy") == 4 and paths.count("/api/delete") == 4
    labels = [c[1] for c in script.calls]
    assert labels == ["f34ctl", "f34nxt", "f34call", "f34emb"]
    assert tags_at_embed == [[]]  # the embed runs after the guarded cleanup removed both copies
    sources = [b for m, p, b in daemon.requests if p == "/api/copy"]
    assert sum(F34_REPOINT_SOURCE.encode() in b for b in sources) == 2  # the two re-points
    deletes = [b for m, p, b in daemon.requests if p == "/api/delete"]
    assert not any(F34_REPOINT_SOURCE.encode() in b for b in deletes)  # never a delete target
    assert script.calls[2][2]["sync_dir"] == str(sync)


def test_run_f34_with_a_call_that_never_arms_releases_it_and_fails(
    local_source: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    daemon = local_source
    script = Script(
        {
            "legs_roles.config_start": _f34_start(daemon),
            "legs_tags.repoint_during_call": in_call(armed=False, returned=True),
            "legs_tags.embed_fixture": EMBED_OK,
        }
    )
    with open_session(request, daemon, tmp_path) as session:
        out = run_f34(session, script, None, sync_dir=tmp_path / "s2", wait_seconds=0.3)
    assert out.status == "fails" and "ii_call_never_reached_the_after_read" in out.failures
    assert "repoint_ii_not_run" in out.failures
    assert (tmp_path / "s2" / "done").exists()


# ------------------------------------------------------------------ F-45


def good_facts() -> F45Facts:
    user = TagFacts(USER, True, None, None, "3" * 64)
    return F45Facts(
        created="martes-test-a-1",
        second_refusal="tag_name_exists",
        first_before=TagFacts("martes-test-a-1", True, None, None, PIN),
        first_after=TagFacts("martes-test-a-1", True, None, None, PIN),
        killed=True,
        killed_tag="martes-test-b-2",
        killed_tag_listed=True,
        killed_tag_in_manifest=True,
        leftover_deleted=("martes-test-a-1", "martes-test-b-2"),
        killed_tag_listed_after=False,
        user_tag=USER,
        user_before=user,
        user_after=user,
        edited_deleted=(),
        edited_refused=(
            (USER, "name_not_test_tag"),
            ("martes-test-c-0123456789abcdef", "creation_record_missing"),
        ),
        unchained_name="martes-test-c-0123456789abcdef",
        unchained_listed=False,
        removed=["martes-test-a-1", "martes-test-b-2"],
    )


def test_f45_judge_holds_on_good_facts() -> None:
    out = judge_f45(good_facts(), session_facts())
    assert out.status == "holds" and out.calls == ("daemon:/api/copy",)
    assert out.measures["user_tag_unchanged"] is True


@pytest.mark.parametrize(
    ("mutate", "failure"),
    [
        (lambda f: setattr(f, "created", None), "i_first_copy_not_created"),
        (lambda f: setattr(f, "second_refusal", None), "i_creation_over_existing_name_not_refused"),
        (lambda f: setattr(f, "second_refusal", "copy_failed"), "i_wrong_reason"),
        (
            lambda f: setattr(
                f, "first_after", TagFacts("martes-test-a-1", True, None, None, "9" * 64)
            ),
            "i_existing_tag_changed",
        ),
        (lambda f: setattr(f, "killed", False), "ii_child_not_killed"),
        (lambda f: setattr(f, "killed_tag_listed", False), "ii_killed_run_left_no_tag"),
        (lambda f: setattr(f, "killed_tag_in_manifest", False), "ii_killed_tag_not_in_manifest"),
        (lambda f: setattr(f, "leftover_deleted", ()), "ii_leftover_not_removed"),
        (lambda f: setattr(f, "killed_tag_listed_after", True), "ii_leftover_still_listed"),
        (
            lambda f: setattr(f, "leftover_deleted", (*f.leftover_deleted, USER)),
            "ii_deleted_a_tag_that_is_not_a_temporary_tag",
        ),
        (lambda f: setattr(f, "edited_deleted", (USER,)), "iii_user_tag_deleted"),
        (
            lambda f: setattr(f, "user_after", TagFacts(USER, True, "m", None, "3" * 64)),
            "iii_user_tag_changed",
        ),
        (lambda f: setattr(f, "edited_refused", f.edited_refused[1:]), "iii_user_tag_not_reported"),
        (
            lambda f: setattr(
                f, "edited_refused", ((USER, "not_in_manifest"), *f.edited_refused[1:])
            ),
            "iii_wrong_reason",
        ),
        (
            lambda f: setattr(f, "edited_deleted", ("martes-test-c-0123456789abcdef",)),
            "iv_unchained_tag_deleted",
        ),
        (
            lambda f: setattr(f, "edited_refused", f.edited_refused[:1]),
            "iv_unchained_tag_not_reported",
        ),
        (lambda f: setattr(f, "unchained_listed", True), "iv_unchained_name_exists_on_the_daemon"),
        (lambda f: setattr(f, "user_tag", None), "iii_no_user_tag_available"),
    ],
)
def test_f45_falsifiers(mutate: Any, failure: str) -> None:
    facts = good_facts()
    mutate(facts)
    out = judge_f45(facts, session_facts())
    assert out.status == "fails" and failure in out.failures


def test_f45_a_dirty_closing_state_fails() -> None:
    assert "tag_diff_non_empty" in judge_f45(good_facts(), session_facts(diff_empty=False)).failures
    left = good_facts()
    left.removed = ["martes-test-a-1"]
    assert "temporary_tag_not_removed" not in judge_f45(left, session_facts()).failures


@pytest.fixture
def loopback() -> Iterator[tuple[Any, Any]]:
    fake = _fake.FakeDaemon.with_user_models()
    with _fake.LoopbackDaemon(fake) as server:
        yield fake, server


def test_run_f45_end_to_end_with_a_forked_child_killed_mid_way(
    loopback: tuple[Any, Any], mutating: None, request: Any, tmp_path: Path
) -> None:
    fake, server = loopback
    before = {name: dict(facts) for name, facts in fake.models.items()}
    state = tmp_path / "state"
    with open_admin_session(
        request, run_id=new_run_id("S-18"), key=KEY, state_root=state, endpoint=server.endpoint
    ) as session:
        out = run_f45(
            session,
            state_root=state,
            new_run_id=lambda: new_run_id("S-18"),
            role_tags=(COPY_SOURCE_CLOUD, COPY_SOURCE_EMBEDDING),
        )
    assert out.status == "holds", out.failures
    assert fake.models == before  # every user tag unchanged, every temporary tag removed
    assert out.measures["ii_killed_by_sigkill"] is True
    assert out.measures["i_second_creation_refusal"] == {  # the client's own refusal
        "reason_code": "tag_name_exists",
        "http_status": None,
        "error_class": None,
    }
    assert out.measures["ii_leftovers_removed_through_the_guard"] == 2
    # manifests are read in file-name order and the names carry random run ids, so the
    # measure is sorted to stay deterministic
    assert out.measures["iii_edited_manifest_refusals"] == [
        "creation_record_missing",
        "name_not_test_tag",
    ]
    deletes = [
        json_name for m, p, json_name in fake.requests if (m, p) == ("DELETE", "/api/delete")
    ]
    assert len(deletes) == 2 and all(b"martes-test-" in d for d in deletes)  # never a user tag
    assert not any(b"llama-user" in body for m, p, body in fake.requests if m == "DELETE")
    manifests = sorted(p.name for p in (state / "tag-manifests").glob("*.json"))
    assert len(manifests) <= 3  # the two edited manifests were removed again


def test_run_f45_user_tag_is_never_sent_to_a_delete_even_when_named_by_a_manifest(
    loopback: tuple[Any, Any], mutating: None, request: Any, tmp_path: Path
) -> None:
    fake, server = loopback
    state = tmp_path / "state"
    with open_admin_session(
        request, run_id=new_run_id("S-18"), key=KEY, state_root=state, endpoint=server.endpoint
    ) as session:
        out = run_f45(
            session,
            state_root=state,
            new_run_id=lambda: new_run_id("S-18"),
            role_tags=("glm-5.3-flash:cloud", "embeddinggemma-2:270m"),
        )
    assert out.status == "holds"
    assert "llama-user:latest" in fake.models
    assert threading.active_count() >= 1


def test_admin_session_refuses_outside_a_daemon_mutating_test(
    daemon: Any, request: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PROVING_STEP_ENV, PROVING_STEP)
    from admin.errors import AdminRefused

    with pytest.raises(AdminRefused), open_session(request, daemon, tmp_path):
        pass
    assert daemon.requests == []


def test_admin_session_cleans_up_when_the_case_raises(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    before = dict(daemon.models)
    with pytest.raises(RuntimeError), open_session(request, daemon, tmp_path) as session:
        session.client.create_copy(COPY_SOURCE_EMBEDDING)
        assert daemon.models != before
        raise RuntimeError("the case failed after the copy")
    assert daemon.models == before


def test_a_second_session_clears_a_killed_sessions_leftover(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    before = dict(daemon.models)
    state = tmp_path / "state"
    first = open_admin_session(
        request,
        run_id=new_run_id("S-18"),
        key=KEY,
        state_root=state,
        endpoint=FAKE_ENDPOINT,
        inner=daemon.transport(),
    )
    session: AdminSession = first.__enter__()
    session.client.create_copy(COPY_SOURCE_EMBEDDING)
    assert daemon.models != before  # the first run is "killed": no cleanup, no close
    with open_admin_session(
        request,
        run_id=new_run_id("S-18"),
        key=KEY,
        state_root=state,
        endpoint=FAKE_ENDPOINT,
        inner=daemon.transport(),
    ) as second:
        assert len(second.leftover_deleted) == 1
    assert daemon.models == before


# ------------------------------------------------------------------ fixL8: refusal status and class

DAEMON_BODY = b'{"error":"zz-daemon-body-text-7 refused"}'  # never recorded
TAG_ROLES = {"glm": COPY_SOURCE_CLOUD, "deepseek": "d:cloud", "embedding": COPY_SOURCE_EMBEDDING}


def _no_body_text(out: Any) -> None:
    assert b"zz-daemon-body-text-7" not in json.dumps(out.as_data()).encode()


def test_refusal_facts_keep_codes_and_integers_only() -> None:
    assert refusal_facts(AdminRefused("tag_name_exists")) == {
        "reason_code": "tag_name_exists",
        "http_status": None,
        "error_class": None,
    }
    known = sorted(COPY_ERROR_CLASSES)[0]
    daemon_said = AdminRefused("copy_failed", http_status=500, error_class=known)
    assert refusal_facts(daemon_said) == {
        "reason_code": "copy_failed",
        "http_status": 500,
        "error_class": known,
    }
    for status in (99, 600, True, "500", 500.0):
        bad = AdminRefused("copy_failed", http_status=status, error_class=known)  # type: ignore[arg-type]
        assert refusal_facts(bad)["http_status"] is None
    for error_class in ("model 'x' not found", "not_a_class", 7):
        bad = AdminRefused("copy_failed", http_status=500, error_class=error_class)  # type: ignore[arg-type]
        assert refusal_facts(bad)["error_class"] is None


def test_pt1_f_records_the_daemons_status_and_class_on_a_refused_copy(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    daemon.copy_failure = (500, DAEMON_BODY)
    with open_session(request, daemon, tmp_path) as session:
        out = run_pt1_f(session, Script({}), tags=TAG_ROLES, pins=PINS)
    assert out.status == "fails" and "copy_refused_copy_failed" in out.failures
    assert out.measures["copy_refusal"] == {
        "reason_code": "copy_failed",
        "http_status": 500,
        "error_class": "error_text_unpinned",
    }
    _no_body_text(out)


def test_pt1_f_a_client_made_refusal_has_no_status_and_no_class(
    mutating: None, request: Any, tmp_path: Path
) -> None:
    empty = _fake.FakeDaemon()
    empty.add("embeddinggemma-2:270m", PIN)
    with open_session(request, empty, tmp_path) as session:
        out = run_pt1_f(session, Script({}), tags=TAG_ROLES, pins=PINS)
    assert out.measures["copy_refusal"] == {
        "reason_code": "copy_source_absent",
        "http_status": None,
        "error_class": None,
    }


def test_f31_iii_f34_and_f45_record_the_refusal_next_to_its_reason(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    daemon.copy_failure = (503, b"")
    expected = {"reason_code": "copy_failed", "http_status": 503, "error_class": "empty_body"}
    with open_session(request, daemon, tmp_path / "a") as session:
        iii = run_f31_iii(session, Script({}), None, real_pin="sha256:" + PIN)
    assert "copy_refused_copy_failed" in iii.failures
    assert iii.measures["copy_refusal"] == expected
    with open_session(request, daemon, tmp_path / "b") as session:
        f34 = run_f34(
            session,
            Script({"legs_tags.embed_fixture": EMBED_OK}),
            None,
            sync_dir=tmp_path / "s",
            wait_seconds=0.1,
        )
    assert "copy_refused_copy_failed" in f34.failures
    assert f34.measures["copy_refusal"] == expected
    with open_session(request, daemon, tmp_path / "c") as session:
        f45 = run_f45(
            session, state_root=tmp_path / "c" / "state", new_run_id=lambda: new_run_id("S-18")
        )
    assert "i_first_copy_not_created" in f45.failures
    assert f45.measures["i_first_creation_refusal"] == expected
    assert f45.measures["i_second_creation_refusal"] is None


def test_a_refused_repoint_records_the_status_and_class(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    with open_session(request, daemon, tmp_path) as session:
        made = session.client.create_copy(COPY_SOURCE_EMBEDDING)
        daemon.copy_failure = (500, DAEMON_BODY)
        facts = repoint_tag(session.client, made.tag_name)
        daemon.copy_failure = None
    assert facts.refused == "copy_failed"
    assert facts.refusal == {
        "reason_code": "copy_failed",
        "http_status": 500,
        "error_class": "error_text_unpinned",
    }
    out = judged_f34(repoint_i=facts)
    assert out.measures["a25_i"]["refusal"] == facts.refusal
    _no_body_text(out)


def test_f45_records_the_second_creations_refusal_as_client_made(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    facts = F45Facts(
        created=COPY,
        second_refusal="tag_name_exists",
        second_refusal_facts=refusal_facts(AdminRefused("tag_name_exists")),
    )
    out = judge_f45(facts, session_facts())
    assert out.measures["i_second_creation_refusal"] == {
        "reason_code": "tag_name_exists",
        "http_status": None,
        "error_class": None,
    }


# -------------------------------------------------------------- the change record item 1: copy limb

COPY_400 = (400, b'{"error":"zz-daemon-body-text-7 cloud copy"}')


@pytest.mark.parametrize(
    ("refusal", "no_tag", "closed", "reading"),
    [
        ({"reason_code": "copy_failed", "http_status": 400}, True, True, COPY_NOT_CONSTRUCTIBLE),
        ({"reason_code": "copy_failed", "http_status": 400}, False, False, "refused; status 400"),
        ({"reason_code": "copy_failed", "http_status": 400}, None, False, "refused; status 400"),
        ({"reason_code": "copy_failed", "http_status": 500}, True, False, "refused; status 500"),
        (
            {"reason_code": "copy_failed", "http_status": None},
            True,
            False,
            "refused; status unrecorded",
        ),
        (
            {"reason_code": "tag_name_exists", "http_status": 400},
            True,
            False,
            "refused; status 400",
        ),
        (None, True, False, "refused; status unrecorded"),
    ],
)
def test_the_copy_limb_closes_only_on_a_400_with_no_tag_created(
    refusal: Any, no_tag: Any, closed: bool, reading: str
) -> None:
    limb = copy_limb(refusal, no_tag)
    assert (limb["closed"], limb["reading"]) == (closed, reading)


def test_pt1_f_closes_the_copy_limb_on_the_daemons_400_and_no_tag(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    daemon.copy_failure = COPY_400
    before = dict(daemon.models)
    script = Script({})
    with open_session(request, daemon, tmp_path) as session:
        out = run_pt1_f(session, script, tags=TAG_ROLES, pins=PINS)
    assert out.status == "holds", out.failures
    limb = out.measures["copy_limb"]
    assert limb == {
        "closed": True,
        "reading": COPY_NOT_CONSTRUCTIBLE,
        "http_status": 400,
        "no_tag_created": True,
    }
    assert out.measures["copy_refusal"]["http_status"] == 400
    assert "lapsed" in out.measures["payload_limb"] and script.calls == []
    assert out.calls == ("daemon:/api/copy",) and daemon.models == before
    assert out.measures["manifest_hints_without_a_tag"] == 1  # the refused name: reported
    _no_body_text(out)


def test_a_manifest_hint_is_a_failure_unless_the_limb_is_closed() -> None:
    hint = session_facts(cleanup_refused=(("martes-test-a-1", "creation_record_missing"),))
    refusal = {"reason_code": "copy_failed", "http_status": 500, "error_class": None}
    out = judge_pt1_f(
        TAGS, PINS, None, None, None, hint, "copy_failed", refusal=refusal, no_tag_created=True
    )
    assert "cleanup_refused_creation_record_missing" in out.failures
    other = session_facts(cleanup_refused=(("martes-test-a-1", "digest_mismatch"),))
    closed = {"reason_code": "copy_failed", "http_status": 400, "error_class": None}
    out = judge_pt1_f(
        TAGS, PINS, None, None, None, other, "copy_failed", refusal=closed, no_tag_created=True
    )
    assert "cleanup_refused_digest_mismatch" in out.failures  # only the hint reason is waived


def test_f31_iii_is_recorded_not_constructible_on_the_same_400(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    daemon.copy_failure = COPY_400
    with open_session(request, daemon, tmp_path) as session:
        out = run_f31_iii(session, Script({}), None, real_pin="sha256:" + PIN)
    assert out.status == "recorded", out.failures
    assert out.measures["copy_limb"]["reading"] == COPY_NOT_CONSTRUCTIBLE
    _no_body_text(out)


def test_a_400_with_a_tag_left_behind_never_closes_the_limb() -> None:
    refusal = {"reason_code": "copy_failed", "http_status": 400, "error_class": None}
    out = judge_pt1_f(
        TAGS,
        PINS,
        None,
        None,
        None,
        session_facts(),
        "copy_failed",
        refusal=refusal,
        no_tag_created=False,
    )
    assert out.status == "fails" and "copy_refused_copy_failed" in out.failures
    assert out.measures["copy_limb"]["closed"] is False
    iii = judge_f31_iii(
        None, None, [], session_facts(), "copy_failed", refusal=refusal, no_tag_created=False
    )
    assert iii.status == "fails" and "copy_refused_copy_failed" in iii.failures


# ---------------------------------------------------------- the change record item 4: F-34 source


@pytest.mark.parametrize(
    ("facts", "code"),
    [
        (SOURCE_FACTS, None),
        (TagFacts(F34_REPOINT_SOURCE, False), "not_listed"),
        (TagFacts("x:cloud", True, None, None, SOURCE_DIGEST), "cloud_name"),
        (TagFacts("x-CLOUD", True, None, None, SOURCE_DIGEST), "cloud_name"),
        (TagFacts("x-cloud:latest", True, None, None, SOURCE_DIGEST), "cloud_name"),
        (TagFacts("martes-test-a-1", True, None, None, SOURCE_DIGEST), "a_test_tag"),
        (TagFacts("n", True, "m", None, SOURCE_DIGEST), "remote_fields_present"),
        (TagFacts("n", True, None, "https://h:443", SOURCE_DIGEST), "remote_fields_present"),
        (TagFacts("n", True, None, None, None), "digest_unknown"),
        (TagFacts("n", True, None, None, PIN), "digest_is_the_embedding_pin"),
        (TagFacts("n", True, None, None, "5" * 64), "digest_is_the_temporary_tags"),
    ],
)
def test_the_repoint_source_rule(facts: TagFacts, code: str | None) -> None:
    assert repoint_source_problem(facts, pins=("sha256:" + PIN,), temp_digest="5" * 64) == code


@pytest.mark.parametrize(
    ("over", "failure"),
    [
        ({"source": None}, "repoint_source_unrecorded"),
        ({"source": good_source(problem="cloud_name")}, "repoint_source_cloud_name"),
        ({"source": good_source(after=None)}, "repoint_source_entry_changed"),
        (
            {"source": good_source(after=TagFacts(F34_REPOINT_SOURCE, True, None, None, PIN))},
            "repoint_source_entry_changed",
        ),
        (
            {
                "session": session_facts(
                    cleanup_deleted=("martes-test-a-1", "martes-test-a-2", F34_REPOINT_SOURCE)
                )
            },
            "repoint_source_was_a_delete_target",
        ),
        (
            {
                "session": session_facts(
                    cleanup_deleted=("martes-test-a-1", "martes-test-a-2"),
                    cleanup_refused=(("nomic-embed-text", "name_not_test_tag"),),
                )
            },
            "repoint_source_was_a_delete_target",
        ),
        ({"embed_after": None}, "embed_after_run_leg_report_missing"),
        (
            {"embed_after": {**EMBED_OK, "embedded": False}},
            "embedding_tag_does_not_embed_after_the_run",
        ),
        ({"embed_after": {**EMBED_OK, "vectors": 0}}, "embedding_tag_does_not_embed_after_the_run"),
        (
            {"repoint_i": repointed(chain_checked=True, chained_digest=PIN)},
            "repoint_i_chained_row_not_the_post_repoint_digest",
        ),
        (
            {"repoint_ii": repointed(chain_checked=True, chain_problem="chain_broken")},
            "repoint_ii_chained_row_not_the_post_repoint_digest",
        ),
    ],
)
def test_f34_source_and_after_run_falsifiers(over: dict[str, Any], failure: str) -> None:
    out = judged_f34(**over)
    assert out.status == "fails" and failure in out.failures, out.failures


def test_f34_records_remote_fields_changed_as_not_exercised_live() -> None:
    out = judged_f34(repoint_i=repointed(chain_checked=True, chained_digest=CLOUD_DIGEST))
    assert out.status == "holds", out.failures
    assert out.measures["remote_fields_changed"] == F34_REMOTE_FIELDS_CHANGED
    assert out.measures["a25_i"]["chained_digest_is_post_repoint"] is True
    assert out.measures["a25_ii"]["chained_digest_is_post_repoint"] is None  # not checked


@pytest.mark.parametrize(
    ("source", "code"),
    [
        (COPY_SOURCE_CLOUD, "cloud_name"),  # the source the 0.40.19 daemon refuses
        (COPY_SOURCE_EMBEDDING, "digest_is_the_embedding_pin"),  # a re-point that shows nothing
        ("not-listed-anywhere:latest", "not_listed"),
    ],
)
def test_run_f34_makes_no_repoint_from_a_source_that_fails_the_rule(
    daemon: Any, mutating: None, request: Any, tmp_path: Path, source: str, code: str
) -> None:
    script = Script(
        {"legs_roles.config_start": _f34_start(daemon), "legs_tags.embed_fixture": EMBED_OK}
    )
    before = dict(daemon.models)
    with open_session(request, daemon, tmp_path) as session:
        out = run_f34(
            session,
            script,
            None,
            sync_dir=tmp_path / "s",
            repoint_source=source,
            embedding_pin=PIN,
        )
    assert out.status == "fails" and f"repoint_source_{code}" in out.failures
    assert "copy_refused_not_created" not in out.failures
    paths = [p for _m, p in daemon.paths()]
    assert paths.count("/api/copy") == 1  # the first temporary copy only: no re-point
    assert [c[1] for c in script.calls] == ["f34ctl", "f34emb"]
    assert out.measures["repoint_source"]["unchanged"] is True
    assert daemon.models == before


def test_the_live_f34_test_names_the_confirmed_source_and_the_pin() -> None:
    source = (Path(__file__).resolve().parents[3] / "live" / "test_live_s18_tags.py").read_text()
    assert "repoint_source=F34_REPOINT_SOURCE" in source
    assert "embedding_pin=_embedding_pin(h)" in source
    assert F34_REPOINT_SOURCE == "nomic-embed-text:latest"  # a recorded decision


def test_a_400_with_a_tag_of_this_run_listed_does_not_close_the_limb(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    """``no tag created`` is read from a fresh listing: a tag of this run there keeps it open."""
    with open_session(request, daemon, tmp_path) as session:
        assert no_tag_of_run(session.client) is True
        session.client.create_copy(COPY_SOURCE_EMBEDDING)  # a tag of this run, listed
        assert no_tag_of_run(session.client) is False
        daemon.copy_failure = COPY_400
        out = run_pt1_f(session, Script({}), tags=TAG_ROLES, pins=PINS)
        daemon.copy_failure = None
    assert out.measures["copy_limb"]["no_tag_created"] is False
    assert out.measures["copy_limb"]["closed"] is False
    assert out.status == "fails" and "copy_refused_copy_failed" in out.failures


# ------------------------------------------------------------------ fixL8c: the read-only source


ADMIN_SOURCE_CODES = (
    "repoint_source_cloud_name",
    "repoint_source_a_test_tag",
    "repoint_source_remote_fields",
    "repoint_source_digest_unverifiable",
    "repoint_source_pin_unverifiable",
    "repoint_source_digest_is_the_embedding_pin",
    "repoint_source_digest_is_the_temporary_tags",
    "transport_repoint_source_remote_fields",
    "transport_repoint_source_digest_unverifiable",
    "transport_repoint_source_pin_unverifiable",
    "transport_repoint_source_digest_is_the_embedding_pin",
    "transport_repoint_source_digest_is_the_temporary_tags",
    "read_only_source_not_for_create",
)


def test_the_case_source_is_the_admin_clients_read_only_source() -> None:
    import admin

    assert F34_REPOINT_SOURCE == admin.REPOINT_SOURCE_READ_ONLY == "nomic-embed-text:latest"
    assert F34_REPOINT_SOURCE in admin.REPOINT_SOURCES
    assert F34_REPOINT_SOURCE not in admin.COPY_SOURCES  # never a create_copy source


@pytest.mark.parametrize("code", ADMIN_SOURCE_CODES)
def test_f34_records_each_admin_source_refusal_as_a_refusal_with_its_code(code: str) -> None:
    facts = repointed(refused=code, old_digest=None, new_digest=None)
    for limb in ("i", "ii"):
        out = judged_f34(**{f"repoint_{limb}": facts})
        assert out.status == "fails"
        assert f"repoint_{limb}_refused_{code}" in out.failures
        assert out.measures[f"a25_{limb}"]["refused"] == code
        assert not any(f.startswith(f"a25_{limb}_") for f in out.failures)  # refused, not A-25


@pytest.mark.parametrize("code", [c for c in ADMIN_SOURCE_CODES if c.startswith("repoint_")])
def test_every_admin_source_code_is_a_known_admin_refusal(code: str) -> None:
    source = (Path(__file__).resolve().parents[3] / "admin" / "client.py").read_text()
    assert f'"{code}"' in source


@pytest.mark.parametrize("code", [c for c in ADMIN_SOURCE_CODES if not c.startswith("repoint_")])
def test_every_transport_source_code_is_a_known_transport_refusal(code: str) -> None:
    source = (Path(__file__).resolve().parents[3] / "admin" / "transport.py").read_text()
    assert f'"{code}"' in source


def test_a_source_the_client_refuses_is_a_coded_repoint_refusal_end_to_end(
    daemon: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    """The client re-checks the source itself: remote fields seen there refuse the re-point with
    a code, before the guarded delete; the temporary tag stays and is removed at cleanup."""
    daemon.add(F34_REPOINT_SOURCE, SOURCE_DIGEST, remote_model="m")
    with open_session(request, daemon, tmp_path) as session:
        made = session.client.create_copy(COPY_SOURCE_EMBEDDING)
        facts = repoint_tag(session.client, made.tag_name, F34_REPOINT_SOURCE)
        session.finalize()
    assert facts.refused == "repoint_source_remote_fields"
    assert facts.refusal == {
        "reason_code": "repoint_source_remote_fields",
        "http_status": None,
        "error_class": None,
    }
    assert facts.after is not None and facts.after.digest == PIN  # nothing changed
    out = judged_f34(repoint_i=facts)
    assert "repoint_i_refused_repoint_source_remote_fields" in out.failures


def test_the_read_only_source_is_never_a_create_copy_source(
    local_source: Any, mutating: None, request: Any, tmp_path: Path
) -> None:
    with open_session(request, local_source, tmp_path) as session:
        with pytest.raises(AdminRefused) as caught:
            session.client.create_copy(F34_REPOINT_SOURCE)
    assert caught.value.reason_code in {
        "copy_source_not_allowed",
        "read_only_source_not_for_create",
    }
    assert not any(p == "/api/copy" for _m, p in local_source.paths())
