"""The digest-keyed classifier wrapper resolution, R1 (the plan record;
the design record, section 3, as corrected by errata 1-2).

``wrapper_for_pin`` is the new, pure, offline-primitive half: the wrapper-side digest join over
``TagEntry`` tuples and the package (or an overridable) classifier directory -- ``load_wrapper``
stays byte-identical. The product and probe compositions resolve by name first and only on the
exact ``classifier_wrapper_missing`` name miss of a pinned local role resolve by the pin
(``RoleBinding.digest_pin``, never the requested tag's live digest), read against ``TagEntry``
tuples the caller already holds -- the product reads once at the seam; the probe reuses its
step-2 entries.

Covered, by the design's acceptance tests:

* T1: no extra read on a resolving path (exactly two ``GET /api/tags`` and one POST);
* T2: the drill's tag resolves; the body's ``model`` is the request's tag;
* T3: a name miss with no digest match: the class and the true wire assertion;
* T4/T4b: the tie rule (two wrappers whose models share the pin) -- primitive and product;
* T5: the join direction -- remove the source entry, resolution refuses;
* T6: the pin, not the live tag -- selection unchanged; the after-check reports
  ``digest_changed``;
* T7: the probe's step order and the step-4 fallback (the entries of step 2, never a re-read);
* T8: the F-31 limbs and the ``ConfigLocked`` home -- the startup role check, unchanged;
* T9: no asset or bundle movement (``freeze_check`` 76/0 and the wrapper sha);
* T10: the resolver is offline-pure (no daemon, no socket);
* T11: ``full_tag`` normalisation on the wrapper side;
* T12: the 13-row class table of the design's section 3.6 as assertions, ``key`` asserted only
  on ``ConfigError`` rows (``LlmError`` rows carry ``role``, the ``DependencyError`` row
  ``service``), plus the wire, ledger and identity-audit column of each row;
* T13: the module graph -- the two new ``classifier`` edges, no cycle;
* T14: the closed key set in both primitives;
* T16: the transport-mapped failure -- ``egress_timeout`` for the timeout case,
  ``daemon_read_failed`` for the non-timeout case, never a bare ``TimeoutError``.

The run-level record of the moved outcomes (D-16-DM-1's include) lives beside the client-layer
table, in ``tests/unit/policy/test_policy_gate_daemon.py``. No test here reads member text, a
hazard payload or the host daemon: everything runs on ``LoopbackDaemon`` (a listener inside the
test process) or offline primitives, with synthetic values only.
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from llm_support import (
    CLASSIFIER_DIGEST,
    CLASSIFIER_TAG,
    EMBED_DIGEST,
    EMBED_TAG,
    Engine,
    LoopbackDaemon,
    audit_fields,
    error_reply,
    synthetic_digest,
    systemone_reply,
    tags_entry,
)

from martes.cli.exit_codes import exit_code_for
from martes.config import ConfigInvalid, ConfigLocked
from martes.contracts import RequestDerived
from martes.egress.errors import DependencyUnavailable
from martes.llm import (
    DaemonClient,
    ModelIdentityChanged,
    ModelUnavailable,
    RoleBinding,
    RoleRegistry,
)
from martes.llm import classifier as classifier_module
from martes.llm import client as client_module
from martes.llm.classifier import (
    WRAPPER_SCHEMA,
    ClassifierWrapper,
    load_wrapper,
    wrapper_for_pin,
)
from martes.llm.identity import TagEntry
from martes.llm.model import DAEMON_SERVICE
from martes.obs.startup_probe import (
    STEP_FAIL,
    STEP_NOT_RUN,
    STEP_PASS,
    StartupProbeSettings,
    read_last,
    run_startup_probe,
)

MARKER = "ZQWRAPRES4410"
REQUEST = f"{MARKER} rank oxide dielectrics from my unpublished notebook"
DRILL_TAG = "martes-test-aa11:1a"
"""A synthetic copy tag in the drill's recorded name form: a name miss with no wrapper asset."""
PIN = synthetic_digest("wrapper-resolution")
PIN2 = synthetic_digest("wrapper-resolution-2")
SITE: dict[str, Any] = {"classifier": (DRILL_TAG, PIN)}
"""The drill shape: the configured tag is the copy, pinned to the digest the source carries."""
SHIP_SITE: dict[str, Any] = {"classifier": (CLASSIFIER_TAG, CLASSIFIER_DIGEST)}
WRAPPER_SHA = "ca57d19f4f7fd8b79a5aa37fa2d6c79c5c9ae6844dd8c69c67e1ca65c737c326"
_WRAPPER_ASSET = "wrapper.autotrust_jev_35b.json"


def _request() -> RequestDerived:
    return RequestDerived(REQUEST)


def _entry(name: str, digest: str | None) -> TagEntry:
    return TagEntry(name=name, model=None, digest=digest, remote_fields=MappingProxyType({}))


def _wrapper_document(model_tag: str, **extra: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "schema": WRAPPER_SCHEMA,
        "status": "",
        "model_tag": model_tag,
        "policy_file": "policy.md",
        "policy_message_role": "system",
        "request_message_role": "user",
        "request_prefix": "",
        "request_suffix": "",
    }
    document.update(extra)
    return document


def _wrapper_dir(tmp_path: Path, documents: dict[str, Any]) -> Path:
    """A classifier directory holding the named wrapper documents (raw text for invalid ones)."""
    root = tmp_path / "classifier"
    root.mkdir(exist_ok=True)
    for name, document in documents.items():
        if isinstance(document, str):
            (root / name).write_text(document, encoding="utf-8")
        else:
            (root / name).write_text(json.dumps(document), encoding="utf-8")
    return root


def _tags_for_drill(
    *, decision_replies: list[Any] | None = None, **drill_fields: Any
) -> LoopbackDaemon:
    """The daemon as the drill leaves it: the copy and the source, both at the pin."""
    fields: dict[str, Any] = {
        "tags": [
            tags_entry(EMBED_TAG, EMBED_DIGEST),
            tags_entry(DRILL_TAG, PIN, **drill_fields),
            tags_entry(CLASSIFIER_TAG, PIN),
        ]
    }
    if decision_replies is not None:
        fields["decision_replies"] = decision_replies
    return LoopbackDaemon(**fields)


def _shipped_entry(**fields: Any) -> dict[str, Any]:
    """The daemon's entry for the shipped tag, with an optional check-forcing field."""
    base: dict[str, Any] = {"digest": CLASSIFIER_DIGEST}
    base.update(fields)
    return tags_entry(CLASSIFIER_TAG, **base)


def _probe_daemon(**fields: Any) -> LoopbackDaemon:
    """A loopback daemon above the probe's version floor (official 0.35.0+)."""
    fields.setdefault("version", "0.40.19")
    return LoopbackDaemon(**fields)


def _spy_on_wrapper_for_pin(monkeypatch: pytest.MonkeyPatch) -> tuple[list[Any], list[str | None]]:
    """A recording pass-through of the client's ``wrapper_for_pin`` (arguments and results)."""
    resolved: list[Any] = []
    pins: list[str | None] = []
    real = classifier_module.wrapper_for_pin

    def spy(pin: str | None, entries: Any, root: Any = None) -> Any:
        pins.append(pin)
        wrapper = real(pin, entries, root)
        resolved.append(wrapper)
        return wrapper

    monkeypatch.setattr(classifier_module, "wrapper_for_pin", spy)
    monkeypatch.setattr(client_module, "wrapper_for_pin", spy)
    return resolved, pins


# ------------------------------------------------------- the primitive (T10, T4, T11, T14, T5)


def test_t10_the_resolver_resolves_offline_from_tagentries_and_a_temp_dir(tmp_path: Path) -> None:
    """No socket, no daemon, no client: ``TagEntry`` tuples and a temp wrapper directory only."""
    root = _wrapper_dir(tmp_path, {"wrapper.a.json": _wrapper_document("tag-a:1b")})
    wrapper = wrapper_for_pin(PIN, (_entry("tag-a:1b", PIN),), root)
    assert wrapper.model_tag == "tag-a:1b" and wrapper.file_name == "wrapper.a.json"
    with pytest.raises(ConfigInvalid) as caught:
        wrapper_for_pin(PIN, (_entry("tag-a:1b", PIN2),), root)
    assert caught.value.reason_code == "classifier_wrapper_missing"
    # And the overridable root default resolves against the shipped package directory, offline.
    shipped = wrapper_for_pin(PIN, (_entry("autotrust-jev:35b", PIN),))
    assert shipped.file_name == _WRAPPER_ASSET


def test_t4_two_wrappers_one_pin_is_ambiguous_with_no_tie_break(tmp_path: Path) -> None:
    """T4: two wrapper files whose models' digests both equal the pin refuse, no tie-break."""
    root = _wrapper_dir(
        tmp_path,
        {
            "wrapper.a.json": _wrapper_document("tag-a:1b"),
            "wrapper.b.json": _wrapper_document("tag-c:1d"),
        },
    )
    entries = (_entry("tag-a:1b", PIN), _entry("tag-c:1d", PIN))
    with pytest.raises(ConfigInvalid) as caught:
        wrapper_for_pin(PIN, entries, root)
    assert caught.value.key == "prompts.classifier" and caught.value.layer == "package"
    assert caught.value.reason_code == "classifier_wrapper_ambiguous"


def test_t4c_only_a_wrapper_whose_model_matches_the_pin_competes(tmp_path: Path) -> None:
    """The complementary primitive: one candidate when the other model's digest differs."""
    root = _wrapper_dir(
        tmp_path,
        {
            "wrapper.a.json": _wrapper_document("tag-a:1b"),
            "wrapper.b.json": _wrapper_document("tag-c:1d"),
        },
    )
    wrapper = wrapper_for_pin(PIN, (_entry("tag-a:1b", PIN), _entry("tag-c:1d", PIN2)), root)
    assert wrapper.file_name == "wrapper.a.json"


def test_t11_the_wrapper_side_resolves_the_full_tag_form(tmp_path: Path) -> None:
    """T11: a ``model_tag`` without a ``:tag`` part resolves against its ``:latest`` entry."""
    root = _wrapper_dir(tmp_path, {"wrapper.a.json": _wrapper_document("tag-a")})
    wrapper = wrapper_for_pin(PIN, (_entry("tag-a:latest", PIN),), root)
    assert wrapper.model_tag == "tag-a"


@pytest.mark.parametrize(
    ("pin", "entries", "reason"),
    [
        # the wrapper's model has no listed entry
        pytest.param(PIN, (_entry("other:1a", PIN),), "classifier_wrapper_missing", id="no-entry"),
        # the wrapper's model's entry carries no digest
        pytest.param(
            PIN, (_entry("tag-a:1b", None),), "classifier_wrapper_missing", id="no-digest"
        ),
        # the wrapper's model lists ambiguously: no match for that wrapper, never an error here
        pytest.param(
            PIN,
            (
                _entry("tag-a:1b", PIN),
                TagEntry(name="tag-a:1b", model="tag-a:1b", digest=PIN, remote_fields={}),
            ),
            "classifier_wrapper_missing",
            id="ambiguous-entry",
        ),
        # a ``None`` pin never admits, whichever digest the list carries
        pytest.param(
            None, (_entry("tag-a:1b", None),), "classifier_wrapper_missing", id="none-pin-none"
        ),
        pytest.param(
            None, (_entry("tag-a:1b", PIN),), "classifier_wrapper_missing", id="none-pin-digest"
        ),
    ],
)
def test_t10_the_zero_match_rule_refuses_offline(
    tmp_path: Path, pin: str | None, entries: tuple[TagEntry, ...], reason: str
) -> None:
    """The zero-match rule of the design's section 3.4, offline, against the temp dir."""
    root = _wrapper_dir(tmp_path, {"wrapper.a.json": _wrapper_document("tag-a:1b")})
    with pytest.raises(ConfigInvalid) as caught:
        wrapper_for_pin(pin, entries, root)
    assert caught.value.reason_code == reason


def test_t14_an_extra_key_refuses_the_closed_shape_in_both_primitives(tmp_path: Path) -> None:
    """T14: the closed key set holds on the digest-keyed path exactly as on the named one."""
    root = _wrapper_dir(tmp_path, {"wrapper.a.json": _wrapper_document("tag-a:1b", extra=1)})
    loads: list[Callable[[], ClassifierWrapper]] = [
        lambda: load_wrapper("tag-a:1b", root),
        lambda: wrapper_for_pin(PIN, (_entry("tag-a:1b", PIN),), root),
    ]
    for load in loads:
        with pytest.raises(ConfigInvalid) as caught:
            load()
        assert caught.value.reason_code == "classifier_wrapper_shape"


def test_t14_a_wrong_schema_value_refuses_in_both_primitives_too(tmp_path: Path) -> None:
    root = _wrapper_dir(
        tmp_path,
        {"wrapper.a.json": _wrapper_document("tag-a:1b", schema="martes.classifier-wrapper/2")},
    )
    with pytest.raises(ConfigInvalid) as caught:
        load_wrapper("tag-a:1b", root)
    assert caught.value.reason_code == "classifier_wrapper_schema"
    with pytest.raises(ConfigInvalid) as caught:
        wrapper_for_pin(PIN, (_entry("tag-a:1b", PIN),), root)
    assert caught.value.reason_code == "classifier_wrapper_schema"


def test_t5_primitive_the_join_is_wrapper_side_not_digest_to_tag(tmp_path: Path) -> None:
    """T5's primitive half: the resolver considers each wrapper's own model, never the digest."""
    root = _wrapper_dir(
        tmp_path,
        {
            "wrapper.a.json": _wrapper_document("tag-a:1b"),
            "wrapper.b.json": _wrapper_document("tag-c:1d"),
        },
    )
    resolved = wrapper_for_pin(PIN, (_entry("tag-a:1b", PIN), _entry("tag-c:1d", PIN2)), root)
    assert resolved.file_name == "wrapper.a.json"
    with pytest.raises(ConfigInvalid) as caught:
        wrapper_for_pin(PIN, (_entry("tag-c:1d", PIN2),), root)  # the source entry is gone
    assert caught.value.reason_code == "classifier_wrapper_missing"


# ------------------------------------------------------ the product path (T1, T2, T3, T5, T6)


def test_t1_a_resolving_path_performs_no_extra_read(
    engine: Engine, run: str, with_classifier: object
) -> None:
    """T1: the shipped tag resolves by name; exactly two GETs and one POST, no third read."""
    daemon = LoopbackDaemon(
        tags=[tags_entry(EMBED_TAG, EMBED_DIGEST), tags_entry(CLASSIFIER_TAG, CLASSIFIER_DIGEST)],
        decision_replies=[systemone_reply()],
    )

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        reply = await client.classify(_request())
        assert reply.model_tag == CLASSIFIER_TAG

    served = engine.run(scenario, daemon, **SHIP_SITE)
    assert served.paths() == [
        "/api/version",
        "/api/tags",
        "/api/tags",
        "/v1/systemone",
        "/api/tags",
    ]


def test_t2_the_drill_tag_resolves_and_the_body_names_the_requests_tag(
    engine: Engine, run: str, with_classifier: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T2: the fallback resolves the shipped wrapper; the POST's ``model`` is the request's tag."""
    resolved, _ = _spy_on_wrapper_for_pin(monkeypatch)
    daemon = _tags_for_drill(decision_replies=[systemone_reply()])

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        reply = await client.classify(_request())
        assert reply.model_tag == DRILL_TAG

    served = engine.run(scenario, daemon, **SITE)
    (wrapper,) = resolved
    assert wrapper.file_name == _WRAPPER_ASSET
    # The resolution read, the identity before-read, the POST, the identity after-read.
    assert served.paths()[2:] == ["/api/tags", "/api/tags", "/v1/systemone", "/api/tags"]
    post = next(r for r in served.requests if r.path == "/v1/systemone")
    body = post.json()
    assert body["model"] == DRILL_TAG
    system, user = body["state"]["messages"]
    assert user["role"] == "user" and user["content"] == REQUEST  # the shipped framing is empty
    assert system["role"] == "system" and MARKER not in json.dumps(system)


def test_t3_a_name_miss_with_no_digest_match_refuses_with_the_true_wire_assertion(
    engine: Engine, run: str, with_classifier: object
) -> None:
    """T3: missing -- key, layer, reason, exit 6, zero POST bytes, one GET, no rows at all."""
    daemon = LoopbackDaemon(tags=[tags_entry(EMBED_TAG, EMBED_DIGEST), tags_entry(DRILL_TAG, PIN)])

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        with pytest.raises(ConfigInvalid) as caught:
            await client.classify(_request())
        assert (caught.value.key, caught.value.layer) == ("prompts.classifier", "package")
        assert caught.value.reason_code == "classifier_wrapper_missing"
        assert exit_code_for(caught.value) == 6

    served = engine.run(scenario, daemon, **SITE)
    assert served.paths().count("/v1/systemone") == 0
    # Exactly one GET after the client's own startup read: the resolution read; nothing after
    # the refusal, and no ledger row and no audit row (it refuses before any of them exists).
    assert served.paths().count("/api/tags") == 2
    assert engine.rows() == []
    assert audit_fields(engine.database, "model_identity_changed") == []


def test_t4b_the_product_tie_rule_reports_ambiguous_and_pins_the_digest_pin(
    engine: Engine,
    run: str,
    with_classifier: object,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """T4b: the tie rule through ``classify``, with the one patch site and the pin captured."""
    root = _wrapper_dir(
        tmp_path,
        {
            "wrapper.a.json": _wrapper_document("tag-a:1b"),
            "wrapper.b.json": _wrapper_document("tag-c:1d"),
        },
    )
    monkeypatch.setattr(classifier_module, "package_classifier_root", lambda: root)
    _, pins = _spy_on_wrapper_for_pin(monkeypatch)
    daemon = LoopbackDaemon(
        tags=[
            tags_entry(EMBED_TAG, EMBED_DIGEST),
            tags_entry(DRILL_TAG, PIN),
            tags_entry("tag-a:1b", PIN),
            tags_entry("tag-c:1d", PIN),
        ]
    )

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        with pytest.raises(ConfigInvalid) as caught:
            await client.classify(_request())
        assert caught.value.reason_code == "classifier_wrapper_ambiguous"

    served = engine.run(scenario, daemon, **SITE)
    assert pins == [PIN]  # the pin passed is the binding's ``digest_pin`` (T4b's second limb)
    assert served.paths().count("/v1/systemone") == 0
    assert engine.rows() == []


def test_t5_the_product_resolution_follows_the_source_wrapper(
    engine: Engine, run: str, with_classifier: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T5: the decisive test -- remove the source entry and the resolution refuses."""
    resolved, _ = _spy_on_wrapper_for_pin(monkeypatch)
    daemon = _tags_for_drill(decision_replies=[systemone_reply()])

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        await client.classify(_request())  # the source is listed: the drill's tag resolves

    served = engine.run(scenario, daemon, **SITE)
    (wrapper,) = resolved
    assert wrapper.file_name == _WRAPPER_ASSET
    assert served.paths().count("/v1/systemone") == 1

    gone = LoopbackDaemon(tags=[tags_entry(EMBED_TAG, EMBED_DIGEST), tags_entry(DRILL_TAG, PIN)])

    async def gone_scenario(client: Any, listener: LoopbackDaemon) -> None:
        with pytest.raises(ConfigInvalid) as caught:
            await client.classify(_request())
        assert caught.value.reason_code == "classifier_wrapper_missing"

    engine.run(gone_scenario, gone, **SITE)
    assert len(resolved) == 1  # the second state never resolved: not even a candidate


def test_t6_the_pin_not_the_live_tag_selects_and_the_after_check_reports_the_repoint(
    engine: Engine, run: str, with_classifier: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T6: re-point the requested tag mid-call; the selection is unchanged and the after-check
    reports ``digest_changed`` -- the drill's own crossing."""
    resolved, _ = _spy_on_wrapper_for_pin(monkeypatch)

    def repoint(daemon: LoopbackDaemon) -> None:
        daemon.tags = [
            tags_entry(EMBED_TAG, EMBED_DIGEST),
            tags_entry(DRILL_TAG, PIN2),
            tags_entry(CLASSIFIER_TAG, PIN),
        ]

    daemon = _tags_for_drill(decision_replies=[systemone_reply()])
    daemon.on_decision = repoint

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        with pytest.raises(ModelIdentityChanged) as caught:
            await client.classify(_request())  # the mid-call re-point of the drill's copy
        assert (
            caught.value.role,
            caught.value.reason_code,
            caught.value.possible_disclosure,
        ) == ("classifier", "digest_changed", True)  # fmt: skip
        # Re-evaluated against the same pin while the requested tag's live digest is now PIN2:
        # the selection is unchanged (a live-tag-keyed resolver would have found no candidate).
        with pytest.raises(ModelIdentityChanged) as re_evaluated:
            await client.classify(_request())
        assert re_evaluated.value.reason_code == "digest_mismatch"
        assert re_evaluated.value.possible_disclosure is False

    engine.run(scenario, daemon, **SITE)
    assert [w.file_name for w in resolved] == [_WRAPPER_ASSET, _WRAPPER_ASSET]
    rows = audit_fields(engine.database, "model_identity_changed")
    assert len(rows) == 2
    (row,) = [r for r in rows if r["possible_disclosure"] is True]
    assert row["payload_class"] == "request_derived" and row["role"] == "classifier"
    assert row["model_tag"] == DRILL_TAG and row["reason_code"] == "digest_changed"


# ---------------------------------------------------------------------- the probe (T7, T8)


def _probe_settings(engine: Engine) -> StartupProbeSettings:
    base = engine.tmp / "data"
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    return StartupProbeSettings(data_dir=base)


def test_t7_the_probe_passes_all_four_steps_for_the_shipped_tag_without_the_fallback(
    engine: Engine, run: str, with_classifier: object
) -> None:
    """T7 (shipped tag): the four steps pass in order; step 4 never resolves by digest."""
    daemon = _probe_daemon(
        tags=[tags_entry(EMBED_TAG, EMBED_DIGEST), _shipped_entry()],
        decision_replies=[error_reply(400)] * 4 + [systemone_reply({"q1": {"noul": 0.9957}})],
    )

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        await run_startup_probe(client, _probe_settings(engine), run_id=run)  # a pass: None

    served = engine.run(scenario, daemon, **SHIP_SITE)
    artifact = read_last(engine.tmp / "data")
    assert artifact is not None
    assert [entry["step"] for entry in artifact["steps"]] == [
        "version_floor",
        "tag_digest",
        "shape_validation",
        "polarity",
    ]
    assert [entry["result"] for entry in artifact["steps"]] == [STEP_PASS] * 4
    # The shipped tag never enters the digest-keyed fallback: one tags read at step 2 only.
    assert served.paths().count("/api/tags") == 2
    assert served.paths().count("/v1/systemone") == 5  # four shape POSTs + the polarity


def test_t7_the_probe_step4_fallback_resolves_the_drill_tag_with_the_step2_entries(
    engine: Engine, run: str, with_classifier: object
) -> None:
    """T7 (drill tag): the new admission -- the probe passes, reusing the step-2 entries."""
    daemon = _probe_daemon(
        tags=[
            tags_entry(EMBED_TAG, EMBED_DIGEST),
            tags_entry(DRILL_TAG, PIN),
            tags_entry(CLASSIFIER_TAG, PIN),
        ],
        decision_replies=[error_reply(400)] * 4 + [systemone_reply({"q1": {"noul": 0.9957}})],
    )

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        await run_startup_probe(client, _probe_settings(engine), run_id=run)  # a pass: None

    served = engine.run(scenario, daemon, **SITE)
    assert served.paths().count("/api/tags") == 2  # step 2's read; the fallback adds no second
    assert served.paths().count("/v1/systemone") == 5
    assert engine.rows()  # the shape and polarity calls are ledger rows, as before


def test_t7_the_step2_member_stops_the_probe_before_polarity(
    engine: Engine, run: str, with_classifier: object
) -> None:
    """T7 (order): a member whose digest moved between start and step 2 fails at step 2."""
    daemon = _probe_daemon(
        tags=[
            tags_entry(EMBED_TAG, EMBED_DIGEST),
            tags_entry(DRILL_TAG, PIN),
            tags_entry(CLASSIFIER_TAG, PIN),
        ]
    )

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        listener.tags = [  # a re-point after the client's own start read
            tags_entry(EMBED_TAG, EMBED_DIGEST),
            tags_entry(DRILL_TAG, PIN2),
            tags_entry(CLASSIFIER_TAG, PIN),
        ]
        with pytest.raises(ConfigLocked) as caught:
            await run_startup_probe(client, _probe_settings(engine), run_id=run)
        assert (caught.value.key, caught.value.layer, caught.value.reason_code) == (
            "models.classifier",
            "package",
            "digest_mismatch",
        )
        assert getattr(caught.value, "startup_step", None) == "tag_digest"

    served = engine.run(scenario, daemon, **SITE)
    artifact = read_last(engine.tmp / "data")
    assert artifact is not None
    assert [(entry["step"], entry["result"]) for entry in artifact["steps"]] == [
        ("version_floor", STEP_PASS),
        ("tag_digest", STEP_FAIL),
        ("shape_validation", STEP_NOT_RUN),
        ("polarity", STEP_NOT_RUN),
    ]
    assert served.paths().count("/v1/systemone") == 0  # zero classifier bytes
    assert engine.rows() == []


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        pytest.param(
            {"remote_model": "m", "remote_host": "https://h.invalid"},
            "remote_field_present",
            id="remote-field",
        ),
        pytest.param({"model": "deepseek-v4.1-flash:cloud"}, "remote_name_form", id="name-form"),
        pytest.param({"digest": None}, "digest_absent", id="digest-absent"),
        pytest.param({"digest": synthetic_digest("moved")}, "digest_mismatch", id="digest-moved"),
    ],
)
def test_t8_the_f31_limbs_keep_the_configlocked_home_at_the_startup_role_check(
    engine: Engine, run: str, with_classifier: object, fields: dict[str, Any], reason: str
) -> None:
    """T8: the four startup limbs refuse from the startup role check, unchanged by R1."""
    daemon = LoopbackDaemon(tags=[tags_entry(EMBED_TAG, EMBED_DIGEST), _shipped_entry(**fields)])
    posts: list[int] = []

    async def main() -> None:
        async with daemon as listener:
            with pytest.raises(ConfigLocked) as caught:
                await engine.start(listener, **SHIP_SITE)
            assert (caught.value.key, caught.value.reason_code) == ("models.classifier", reason)
            assert exit_code_for(caught.value) == 6
            posts.append(sum(1 for r in listener.requests if r.path == "/v1/systemone"))

    asyncio.run(main())
    assert posts == [0]  # zero classifier bytes
    assert engine.rows() == [] and audit_fields(engine.database, "model_identity_changed") == []


# ------------------------------------------------------------------- T9: bundle and asset


def test_t9_the_freeze_check_stays_green_and_the_wrapper_sha_is_unchanged() -> None:
    """T9: no asset or bundle movement under V1a -- the check counts and the pinned sha."""
    tool = Path(__file__).resolve().parents[3] / "evals" / "c26_v1" / "tools" / "freeze_check.py"
    if not tool.is_file():
        pytest.skip("the shipped evals tree is not present")
    command = [sys.executable, "-B", str(tool), "--split", "both"]
    proc = subprocess.run(command, capture_output=True, text=True, check=True)  # noqa: S603
    match = re.search(r"(\d+) checks, (\d+) failed", proc.stdout)
    assert match is not None, proc.stdout[-400:]
    assert (int(match.group(1)), int(match.group(2))) == (76, 0)
    asset = Path(str(files("martes.prompts"))) / "classifier" / _WRAPPER_ASSET
    assert hashlib.sha256(asset.read_bytes()).hexdigest() == WRAPPER_SHA


# ------------------------------------------------------------ T13: the module graph, no cycle


def test_t13_the_llm_module_graph_is_acyclic_and_carries_only_the_declared_new_edges() -> None:
    """T13: ``classifier -> {errors, identity, roles}`` inside ``martes.llm`` and no cycle."""
    src = Path(str(files("martes")))
    graph: dict[str, set[str]] = {}
    for node in sorted((src / "llm").glob("*.py")):
        tree = ast.parse(node.read_text(encoding="utf-8"))
        edges: set[str] = set()
        for item in ast.walk(tree):
            if (
                isinstance(item, ast.ImportFrom)
                and item.module
                and item.module.startswith("martes.llm.")
            ):
                edges.add(item.module.removeprefix("martes.llm."))
        if node.stem == "classifier":
            assert edges == {"errors", "identity", "roles"}, sorted(edges)
        graph[node.stem] = edges

    def has_cycle(node: str, seen: tuple[str, ...]) -> bool:
        if node in seen:
            return True
        return any(has_cycle(target, (*seen, node)) for target in graph.get(node, ()))

    assert not any(has_cycle(name, ()) for name in graph), graph


# ----------------------------------------------------------------------- T16: the mapping


@pytest.mark.parametrize(
    ("scripted", "reason"),
    [
        pytest.param("timeout", "egress_timeout", id="time-cap"),
        pytest.param("daemon-503", "daemon_read_failed", id="non-timeout"),
    ],
)
def test_t16_the_resolution_read_maps_the_transport_failures(
    engine: Engine,
    run: str,
    with_classifier: object,
    monkeypatch: pytest.MonkeyPatch,
    scripted: str,
    reason: str,
) -> None:
    """T16: the mapped classes, never a bare ``TimeoutError``; exit 3, zero POST, no rows.

    The timeout patch is installed **before** the run: the first ``read_tags`` is the client's
    startup role check (delegated), the second is the resolution read at ``client.py:673`` --
    the read the design's section 3.6 row 11 names. Installed inside the scenario it would
    miss the startup read, time out the identity before-read at ``:775`` instead, and pass
    for the wrong reason (finding F-1's landing-site defect). The 503 branch scripts the
    listener and likewise fails the ``:673`` read, inside ``_get``'s own mapping.
    """
    daemon = _tags_for_drill()
    if scripted == "timeout":
        real_read_tags = DaemonClient.read_tags
        state = {"n": 0}

        def startup_then_timeout(self: Any) -> Any:
            state["n"] += 1
            if state["n"] == 1:  # call#1: the client's startup role check read
                return real_read_tags(self)
            # call#2: the resolution read at client.py:673 -- the transport-mapped timeout
            # exactly as a black-holed read raises it (transport._timed_out's construction).
            raise DependencyUnavailable.timed_out(
                DAEMON_SERVICE,
                timeout_phase="awaiting_response",
                tls_verified=False,
                hops=0,
            )

        monkeypatch.setattr(DaemonClient, "read_tags", startup_then_timeout)

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        if scripted != "timeout":
            # The real transport: a non-200 maps to ``daemon_read_failed`` in ``_get``.
            listener.tags_status = 503
        with pytest.raises(DependencyUnavailable) as caught:
            await client.classify(_request())
        assert (caught.value.service, caught.value.reason_code) == (DAEMON_SERVICE, reason)

    served = engine.run(scenario, daemon, **SITE)
    assert served.paths().count("/v1/systemone") == 0  # zero bytes sent
    assert engine.rows() == []
    assert audit_fields(engine.database, "model_identity_changed") == []


def test_t16_the_bound_is_read_from_the_daemon_zone_never_by_waiting() -> None:
    zones = json.loads((files("martes") / "egress" / "policy" / "zones.json").read_bytes())
    assert zones["zones"]["daemon"]["timeout_seconds"] == 300


# ------------------------------------------------ T12 (section 3.6): the class table rows


@dataclass
class _Obs:
    """One row's observations: the class column, the wire, the ledger, the identity audit."""

    exc: BaseException | None = None
    exit_code: int | None = None
    posts: int = 0
    tags_gets: int = 0  # GET /api/tags performed after the client's own startup read
    ledger_rows: int = 0
    identity_rows: int = 0
    key: str | None = None
    layer: str | None = None
    reason: str | None = None
    role: str | None = None
    service: str | None = None


def _obs_of(
    engine: Engine, exc: BaseException | None, paths: list[str], started_with_read: bool = True
) -> _Obs:
    posts = paths.count("/v1/systemone")
    tags_gets = max(paths.count("/api/tags") - (1 if started_with_read else 0), 0)
    obs = _Obs(
        exc=exc,
        exit_code=exit_code_for(exc) if exc is not None else 0,
        posts=posts,
        tags_gets=tags_gets,
        ledger_rows=len(engine.rows()),
        identity_rows=len(audit_fields(engine.database, "model_identity_changed")),
    )
    if exc is not None:
        obs.key = getattr(exc, "key", None)
        obs.layer = getattr(exc, "layer", None)
        obs.reason = getattr(exc, "reason_code", None)
        obs.role = getattr(exc, "role", None)
        obs.service = getattr(exc, "service", None)
    return obs


@dataclass(frozen=True)
class _Row:
    """The expected column of one table row, against the design's section 3.6."""

    cls: type[BaseException] | None
    exit_code: int
    posts: int
    tags_gets: int
    ledger_rows: int
    identity_rows: int
    key: str | None = None
    layer: str | None = None
    reason: str | None = None
    role: str | None = None
    service: str | None = None


_ROWS: dict[str, _Row] = {
    #                 cls, exit, posts, gets, ledger, audit, key, layer, reason
    "01-shipped-tag-healthy": _Row(None, 0, 1, 2, 1, 0),
    "02-f31-limb-startup": _Row(
        ConfigLocked, 6, 0, 0, 0, 0, "models.classifier", "site", "remote_field_present"
    ),
    "03-f31c-probe-step2": _Row(
        ConfigLocked, 6, 0, 1, 0, 0, "models.classifier", "package", "digest_mismatch"
    ),
    "04-f31c-probe-step4-shipped": _Row(None, 0, 5, 1, 5, 0),
    "05-name-miss-no-match": _Row(
        ConfigInvalid, 6, 0, 1, 0, 0, "prompts.classifier", "package", "classifier_wrapper_missing"
    ),
    "06-name-miss-pin-none": _Row(
        ConfigInvalid, 6, 0, 0, 0, 0, "prompts.classifier", "package", "classifier_wrapper_missing"
    ),
    "07-malformed-asset": _Row(
        ConfigInvalid, 6, 0, 0, 0, 0, "prompts.classifier", "package", "classifier_wrapper_invalid"
    ),
    "08-two-wrappers-one-tag": _Row(
        ConfigInvalid,
        6,
        0,
        0,
        0,
        0,
        "prompts.classifier",
        "package",
        "classifier_wrapper_ambiguous",
    ),
    "09-miss-resolves": _Row(None, 0, 1, 3, 1, 0),
    "10a-miss-identity-fail-before": _Row(
        ModelIdentityChanged, 6, 0, 2, 0, 1, reason="remote_field_present", role="classifier"
    ),
    "10b-miss-entry-absent-before": _Row(
        ModelUnavailable, 3, 0, 2, 0, 0, reason="tag_absent", role="classifier"
    ),
    "11-resolution-read-fails": _Row(
        DependencyUnavailable, 3, 0, 1, 0, 0, reason="daemon_read_failed", service=DAEMON_SERVICE
    ),
    "12-two-wrappers-share-pin": _Row(
        ConfigInvalid,
        6,
        0,
        1,
        0,
        0,
        "prompts.classifier",
        "package",
        "classifier_wrapper_ambiguous",
    ),
}


def _classify_row(
    engine: Engine,
    daemon: LoopbackDaemon,
    site: dict[str, Any],
    action: Callable[[LoopbackDaemon], None] | None = None,
    on_client: Callable[[Any], None] | None = None,
) -> _Obs:
    """Start the client over ``daemon``, then classify once and observe the outcome."""
    outcome: dict[str, BaseException | None] = {"exc": None}

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        if action is not None:
            action(listener)
        if on_client is not None:
            on_client(client)
        try:
            await client.classify(_request())
        except BaseException as error:  # noqa: BLE001 - the row's raised class is the assertion
            outcome["exc"] = error

    served = engine.run(scenario, daemon, **site)
    return _obs_of(engine, outcome["exc"], served.paths())


def _startup_failure_row(engine: Engine, daemon: LoopbackDaemon, site: dict[str, Any]) -> _Obs:
    outcome: dict[str, BaseException | None] = {"exc": None}
    paths: list[str] = []

    async def main() -> None:
        async with daemon as listener:
            try:
                await engine.start(listener, **site)
            except BaseException as error:  # noqa: BLE001 - the row's raised class is the record
                outcome["exc"] = error
            paths.extend(r.path for r in listener.requests)

    asyncio.run(main())
    return _obs_of(engine, outcome["exc"], paths)


def _probe_row(
    engine: Engine,
    run: str,
    daemon: LoopbackDaemon,
    site: dict[str, Any],
    action: Callable[[LoopbackDaemon], None] | None = None,
) -> _Obs:
    outcome: dict[str, BaseException | None] = {"exc": None}

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        if action is not None:
            action(listener)
        try:
            await run_startup_probe(client, _probe_settings(engine), run_id=run)
        except BaseException as error:  # noqa: BLE001 - the row's raised class is the record
            outcome["exc"] = error

    served = engine.run(scenario, daemon, **site)
    return _obs_of(engine, outcome["exc"], served.paths())


def _drop_pin(client: Any) -> None:
    """A3's falsifier: a directly constructed binding whose ``digest_pin`` is ``None``."""
    bindings = dict(client._registry.bindings)  # noqa: SLF001 - the A3 falsifier's tool
    dropped = bindings["classifier"]
    bindings["classifier"] = RoleBinding(dropped.spec, dropped.tag, None, dropped.layer)
    client._registry = RoleRegistry(  # noqa: SLF001
        MappingProxyType(bindings), client._registry.remote_name_suffixes
    )


def _name_miss_daemon() -> LoopbackDaemon:
    """The daemon of a plain name-miss row: the copy listed at the pin, the source absent."""
    return LoopbackDaemon(tags=[tags_entry(EMBED_TAG, EMBED_DIGEST), tags_entry(DRILL_TAG, PIN)])


@pytest.mark.parametrize("row_id", sorted(_ROWS), ids=sorted(_ROWS))
def test_t12_the_class_table_is_an_assertion_set(
    engine: Engine,
    run: str,
    with_classifier: object,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    row_id: str,
) -> None:
    """T12: the 13 parameterised assertions over the design's section 3.6, ``key`` scoped to the
    ``ConfigError`` rows (the ``LlmError`` rows carry ``role``, the ``DependencyError`` row
    ``service``), every row against the "under R1" column, with the wire, ledger and
    identity-audit column of the erratum-2 read counts."""
    if row_id == "01-shipped-tag-healthy":
        daemon = LoopbackDaemon(
            tags=[
                tags_entry(EMBED_TAG, EMBED_DIGEST),
                tags_entry(CLASSIFIER_TAG, CLASSIFIER_DIGEST),
            ],
            decision_replies=[systemone_reply()],
        )
        obs = _classify_row(engine, daemon, SHIP_SITE)

    elif row_id == "02-f31-limb-startup":
        daemon = LoopbackDaemon(
            tags=[tags_entry(EMBED_TAG, EMBED_DIGEST), _shipped_entry(remote_model="m")]
        )
        obs = _startup_failure_row(engine, daemon, SHIP_SITE)

    elif row_id == "03-f31c-probe-step2":

        def repoint(listener: LoopbackDaemon) -> None:
            listener.tags = [
                tags_entry(EMBED_TAG, EMBED_DIGEST),
                tags_entry(DRILL_TAG, PIN2),
                tags_entry(CLASSIFIER_TAG, PIN),
            ]

        obs = _probe_row(engine, run, _probe_daemon(tags=_tags_for_drill().tags), SITE, repoint)

    elif row_id == "04-f31c-probe-step4-shipped":
        daemon = _probe_daemon(
            tags=[tags_entry(EMBED_TAG, EMBED_DIGEST), _shipped_entry()],
            decision_replies=[error_reply(400)] * 4 + [systemone_reply({"q1": {"noul": 0.9957}})],
        )
        obs = _probe_row(engine, run, daemon, SHIP_SITE)

    elif row_id == "05-name-miss-no-match":
        obs = _classify_row(engine, _name_miss_daemon(), SITE)

    elif row_id == "06-name-miss-pin-none":
        obs = _classify_row(engine, _tags_for_drill(), SITE, on_client=_drop_pin)

    elif row_id == "07-malformed-asset":
        monkeypatch.setattr(
            classifier_module,
            "package_classifier_root",
            lambda: _wrapper_dir(tmp_path, {"wrapper.a.json": "{not json"}),
        )
        obs = _classify_row(engine, _name_miss_daemon(), SITE)

    elif row_id == "08-two-wrappers-one-tag":
        duplicate = _wrapper_document(DRILL_TAG)
        monkeypatch.setattr(
            classifier_module,
            "package_classifier_root",
            lambda: _wrapper_dir(
                tmp_path, {"wrapper.a.json": duplicate, "wrapper.b.json": dict(duplicate)}
            ),
        )
        obs = _classify_row(engine, _name_miss_daemon(), SITE)

    elif row_id == "09-miss-resolves":
        obs = _classify_row(engine, _tags_for_drill(decision_replies=[systemone_reply()]), SITE)

    elif row_id == "10a-miss-identity-fail-before":

        def remote_drill(listener: LoopbackDaemon) -> None:
            listener.tags = [
                tags_entry(EMBED_TAG, EMBED_DIGEST),
                tags_entry(DRILL_TAG, PIN, remote_model="m", remote_host="https://h.invalid"),
                tags_entry(CLASSIFIER_TAG, PIN),
            ]

        obs = _classify_row(engine, _tags_for_drill(), SITE, remote_drill)

    elif row_id == "10b-miss-entry-absent-before":

        def drop_drill(listener: LoopbackDaemon) -> None:
            listener.tags = [tags_entry(EMBED_TAG, EMBED_DIGEST), tags_entry(CLASSIFIER_TAG, PIN)]

        obs = _classify_row(engine, _tags_for_drill(), SITE, drop_drill)

    elif row_id == "11-resolution-read-fails":

        def fail_read(listener: LoopbackDaemon) -> None:
            listener.tags_status = 503

        obs = _classify_row(engine, _tags_for_drill(), SITE, fail_read)

    else:  # row_id == "12-two-wrappers-share-pin"
        monkeypatch.setattr(
            classifier_module,
            "package_classifier_root",
            lambda: _wrapper_dir(
                tmp_path,
                {
                    "wrapper.a.json": _wrapper_document("tag-x:1a"),
                    "wrapper.b.json": _wrapper_document("tag-y:1a"),
                },
            ),
        )
        daemon = LoopbackDaemon(
            tags=[
                tags_entry(EMBED_TAG, EMBED_DIGEST),
                tags_entry(DRILL_TAG, PIN),
                tags_entry("tag-x:1a", PIN),
                tags_entry("tag-y:1a", PIN),
            ]
        )
        obs = _classify_row(engine, daemon, SITE)

    expected = _ROWS[row_id]
    assert (obs.exc is None) == (expected.cls is None), (type(obs.exc), row_id)
    if expected.cls is not None:
        assert type(obs.exc) is expected.cls, (type(obs.exc), row_id)
    assert obs.exit_code == expected.exit_code, (obs.exit_code, row_id)
    assert obs.posts == expected.posts, (obs.posts, row_id)
    assert obs.tags_gets == expected.tags_gets, (obs.tags_gets, row_id)
    assert obs.ledger_rows == expected.ledger_rows, (obs.ledger_rows, row_id)
    assert obs.identity_rows == expected.identity_rows, (obs.identity_rows, row_id)
    # ``key`` rides only the ``ConfigError`` rows (section 9.2); the ``LlmError`` rows carry
    # ``role`` and the ``DependencyError`` row ``service``.
    assert obs.key == expected.key, (obs.key, row_id)
    assert obs.layer == expected.layer, (obs.layer, row_id)
    assert obs.reason == expected.reason, (obs.reason, row_id)
    assert obs.role == expected.role, (obs.role, row_id)
    assert obs.service == expected.service, (obs.service, row_id)
