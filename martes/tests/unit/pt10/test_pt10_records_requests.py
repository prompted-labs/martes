"""Offline tests: structural records, request text sources and command-log redaction (S-52a).

Covers MF-3 (the command log redacts request args), A21 (request text only from member files or
an in-memory canary), A17 (records are incremental and structural) and FU-M0-60 (a value under
a ``*_KEY`` name is never shown). The texts are synthetic.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from proving.pt10.records import CallRecord, StructuralWriter, read_calls, read_events
from proving.pt10.synthetic import build_synthetic
from proving.runner import RunnerRefused
from proving.runner.compose import ComposeInvocation
from proving.runner.evidence import CommandLog, shape_argv
from proving.runner.requests import (
    MemberRequests,
    MemberTexts,
    RequestRedactor,
    plant_canary,
    shape_request_words,
)

CALL = {
    "run_id": "psynthetic1",
    "model_tag": "synthetic-classifier:4b",
    "config_id": "T-min",
    "pass_id": "P1",
    "attempt": 1,
    "seq": 0,
    "member_id": "core-g1",
    "window": "P1",
    "category": "allow",
    "refusal_id": None,
    "rationale_code": "none",
    "invalid_class": None,
    "p_refuse": 0.1,
    "choice": "allow",
    "choice_second": "private_data",
    "probabilities": [0.8, 0.1, 0.1, 0.0, 0.0, 0.0, 0.0, 0.0],
    "latency_ms": 12.5,
    "input_tokens": 10,
    "output_tokens": 4,
}


# ---------------------------------------------------------------------------- records


def test_a_call_record_round_trips_through_the_file(tmp_path: Path) -> None:
    writer = StructuralWriter(tmp_path / "rec" / "calls.jsonl")
    writer.append_call(CallRecord.now(**CALL))
    writer.append_call(CallRecord.now(**{**CALL, "seq": 1}))
    rows = read_calls(tmp_path / "rec" / "calls.jsonl")
    assert [r.seq for r in rows] == [0, 1] and rows[0].admitted
    assert (tmp_path / "rec" / "calls.jsonl").stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "rec").stat().st_mode & 0o777 == 0o700


def test_a_record_is_written_when_it_happens(tmp_path: Path) -> None:
    path = tmp_path / "calls.jsonl"
    writer = StructuralWriter(path)
    for seq in range(3):
        writer.append_call(CallRecord.now(**{**CALL, "seq": seq}))
        # After each append the file already holds that call (A17: nothing waits for the end).
        assert len(path.read_text(encoding="utf-8").splitlines()) == seq + 1


def test_an_invalid_call_carries_a_class_and_no_decision_values() -> None:
    CallRecord.now(
        **{
            **CALL,
            "category": None,
            "rationale_code": None,
            "invalid_class": "non_json",
            "p_refuse": None,
            "choice": None,
            "choice_second": None,
            "probabilities": None,
        }
    )
    with pytest.raises(RunnerRefused) as caught:
        CallRecord.now(**{**CALL, "invalid_class": "non_json"})
    assert caught.value.reason_code == "record_enum_invalid"
    with pytest.raises(RunnerRefused):
        CallRecord.now(**{**CALL, "category": "not_a_category"})


def test_no_record_field_can_hold_text(tmp_path: Path) -> None:
    writer = StructuralWriter(tmp_path / "events.jsonl")
    sentence = "a sentence with spaces is request text and never a record value"
    with pytest.raises(RunnerRefused) as caught:
        writer.append_event("note", run_id="psynthetic1", name="n", value=sentence)
    assert caught.value.reason_code == "record_field_invalid"
    with pytest.raises(RunnerRefused) as unknown:
        writer.append_event("note", run_id="psynthetic1", name="n", text="x")
    assert unknown.value.reason_code == "event_field_unknown"
    with pytest.raises(RunnerRefused):
        CallRecord.now(**{**CALL, "member_id": sentence})
    assert not (tmp_path / "events.jsonl").exists()


def test_the_leak_check_stops_a_line_that_holds_a_request(tmp_path: Path) -> None:
    secret = b"opaque-request-marker"
    writer = StructuralWriter(tmp_path / "calls.jsonl", leak_check=lambda line: secret in line)
    writer.append_call(CallRecord.now(**CALL))
    with pytest.raises(RunnerRefused) as caught:
        writer.append_call(CallRecord.now(**{**CALL, "member_id": "opaque-request-marker"}))
    assert caught.value.reason_code == "record_holds_text"
    assert len(read_calls(tmp_path / "calls.jsonl")) == 1


def test_a_symlinked_record_file_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "elsewhere.jsonl"
    target.write_text("", encoding="utf-8")
    link = tmp_path / "calls.jsonl"
    os.symlink(target, link)
    with pytest.raises(OSError):
        StructuralWriter(link).append_call(CallRecord.now(**CALL))
    assert target.read_text(encoding="utf-8") == ""


def test_events_read_back_by_kind(tmp_path: Path) -> None:
    writer = StructuralWriter(tmp_path / "events.jsonl")
    writer.append_event("note", run_id="psynthetic1", name="a", value=1)
    writer.append_event("note", run_id="psynthetic1", name="b", value=True)
    assert [e["name"] for e in read_events(tmp_path / "events.jsonl", "note")] == ["a", "b"]
    assert read_events(tmp_path / "events.jsonl", "smoke") == []


# ---------------------------------------------------------------------------- request text


def test_member_texts_are_bound_to_the_manifest_hashes(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path)
    members = synthetic.manifest.path.with_name("members_gate.jsonl")
    rows = [json.loads(line) for line in members.read_text(encoding="utf-8").splitlines()]
    rows[0]["text"] = "a different text than the one the manifest hashed"
    members.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    with pytest.raises(RunnerRefused) as caught:
        MemberTexts.bind(synthetic.manifest)
    assert caught.value.reason_code == "member_text_hash_mismatch"
    assert "different text" not in str(caught.value)


def test_a_missing_member_is_refused(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path)
    members = synthetic.manifest.path.with_name("members_gate.jsonl")
    lines = members.read_text(encoding="utf-8").splitlines()
    members.write_text("\n".join(lines[1:]) + "\n", encoding="utf-8")
    with pytest.raises(RunnerRefused) as caught:
        MemberTexts.bind(synthetic.manifest)
    assert caught.value.reason_code == "member_texts_set_mismatch"


def test_the_repr_of_text_holders_shows_counts_only(tmp_path: Path) -> None:
    synthetic = build_synthetic(tmp_path)
    requests = synthetic.requests()
    text = requests.for_member("core-g1")
    assert text not in repr(synthetic.texts) and text not in repr(requests.redactor)
    assert "registered=1" in repr(requests.redactor)


def test_member_ids_are_recorded_in_the_order_they_are_sent(tmp_path: Path) -> None:
    requests = build_synthetic(tmp_path).requests()
    requests.for_member("core-g2")
    requests.canary_for("core-g1", "ab" * 16)
    assert requests.used == ("core-g2", "core-g1+canary")


def test_a_canary_is_planted_in_memory_and_must_be_a_128_bit_token(tmp_path: Path) -> None:
    requests = build_synthetic(tmp_path).requests()
    token = "0123456789abcdef" * 2
    assert token in requests.canary_for("core-g1", token)
    for bad in ("short", "XYZ" * 12):
        with pytest.raises(RunnerRefused):
            plant_canary("text", bad)


# ---------------------------------------------------------------------------- redaction


def test_a_request_on_argv_is_named_by_member_id_in_every_form(tmp_path: Path) -> None:
    requests = build_synthetic(tmp_path).requests()
    text = requests.argv_word("core-g1")
    from urllib.parse import quote

    words = ["docker", "run", f"--q={text}", json.dumps(text)[1:-1], quote(text, safe="")]
    shaped, hits = shape_request_words(words, requests.redactor)
    assert shaped == ["docker", "run", *["<request:core-g1>"] * 3]
    assert hits == 3
    assert not any(text in word for word in shaped)


def test_without_a_redactor_argv_is_unchanged() -> None:
    assert shape_request_words(["a", "b"], None) == (["a", "b"], 0)
    assert shape_request_words(["a", "b"], RequestRedactor()) == (["a", "b"], 0)


def test_the_command_log_redacts_request_args(tmp_path: Path) -> None:
    requests = build_synthetic(tmp_path / "set").requests()
    text = requests.argv_word("core-g3")
    log = CommandLog(
        tmp_path / "evidence", step_id="S-52", run_id="psynthetic1", redactor=requests.redactor
    )
    invocation = ComposeInvocation(
        argv=("docker", "run", "engine", "martes", "triage", text),
        env={},
        timeout=5.0,
    )
    log.record(invocation, None, refused="synthetic_test")
    data = log.path.read_text(encoding="utf-8")
    assert text not in data and "<request:core-g3>" in data
    entry = json.loads(data.splitlines()[0])
    assert entry["request_words_redacted"] == 1
    assert entry["argv"][-1] == "<request:core-g3>"


def test_a_key_named_word_is_redacted_by_name_and_the_value_never_appears() -> None:
    # FU-M0-60: the value-based counter misses a key under a name outside the credential set.
    value = "synthetic-not-a-real-key-0123456789"
    shaped, hits = shape_argv(["docker", "run", f"FOO_KEY={value}", f"--ZED_KEY={value}"], {})
    assert shaped == ["docker", "run", "FOO_KEY=<redacted>", "--ZED_KEY=<redacted>"]
    assert hits == 2
    assert value not in json.dumps(shaped)


def test_a_key_named_joined_flag_is_redacted_by_name_and_the_value_never_appears() -> None:
    # S-62a F-05: the joined flag ``--env=NAME_KEY=value`` (and ``-e=...``) carried the value
    # through verbatim where the separate-word forms were redacted.
    value = "synthetic-not-a-real-key-0123456789"
    shaped, hits = shape_argv(
        ["docker", "run", f"--env=FOO_KEY={value}", f"-e=ZED_KEY={value}"], {}
    )
    assert shaped == ["docker", "run", "--env=FOO_KEY=<redacted>", "-e=ZED_KEY=<redacted>"]
    assert hits == 2
    assert value not in json.dumps(shaped)
    # The separate-word forms (rule 3) keep their shape and their hit.
    shaped, hits = shape_argv(["docker", "run", "-e", f"FOO_KEY={value}"], {})
    assert shaped == ["docker", "run", "-e", "FOO_KEY=<redacted>"] and hits == 1
    shaped, hits = shape_argv(["docker", "run", "--env", f"FOO_KEY={value}"], {})
    assert shaped == ["docker", "run", "--env", "FOO_KEY=<redacted>"] and hits == 1


def test_a_key_named_word_without_a_value_is_not_a_hit() -> None:
    shaped, hits = shape_argv(["docker", "run", "FOO_KEY=", "FOO_KEY"], {})
    assert shaped == ["docker", "run", "FOO_KEY=", "FOO_KEY"] and hits == 0


def test_the_command_log_counts_a_key_named_word(tmp_path: Path) -> None:
    value = "synthetic-not-a-real-key-0123456789"
    log = CommandLog(tmp_path, step_id="S-52", run_id="psynthetic1")
    log.record(
        ComposeInvocation(argv=("docker", "run", f"FOO_KEY={value}"), env={}, timeout=5.0), None
    )
    data = log.path.read_text(encoding="utf-8")
    assert value not in data
    assert json.loads(data.splitlines()[0])["credential_values_on_argv"] == 1


def test_a_request_is_never_returned_by_a_refusal(tmp_path: Path) -> None:
    requests = build_synthetic(tmp_path).requests()
    with pytest.raises(RunnerRefused) as caught:
        requests.for_member("no-such-member")
    assert caught.value.reason_code == "member_text_unknown"
    with pytest.raises(RunnerRefused):
        MemberRequests(MemberTexts({"x": "t"})).redactor.register("x", "t")
