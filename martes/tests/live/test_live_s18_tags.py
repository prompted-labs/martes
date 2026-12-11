"""The temporary-tag cases of S-18: PT-1 (f), F-31 (iii), F-34 and F-45.

Each is ``daemon_mutating``: it uses the guarded admin client (``admin.client``), the only code
that may change the user's model list, and only to copy one of two fixed sources to a fresh
``martes-test-<run_id>-<hex>`` name and to remove such a recorded tag through the guard. The
admin client talks to the daemon at ``http://127.0.0.1:11434`` from the host; the legs run in the
test-runner container and only *use* the copy by name. State (the chained creation rows and the
tag manifests) persists under ``staging/S-18/admin-state`` so a later run can clear a killed run's
tags (F-45 (ii)). Every case ends with the guarded cleanup and an empty tag diff.
"""

from __future__ import annotations

# D2: enter the capture <-> proving.runner import cycle from the runner side (see proving.cases)
import proving.runner  # noqa: F401

# isort: split

import contextlib
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from admin.names import COPY_SOURCE_CLOUD
from capture.capture import STAGING_ROOT
from martes.llm.roles import normalize_digest
from proving.cases.authorise import Authorisation
from proving.cases.catalog import CaseSpec, case
from proving.cases.counts import daemon_log_observer
from proving.cases.harness import LiveHarness, container_path
from proving.cases.livesupport import bind_legs, conclude_and_settle
from proving.cases.outcome import CaseOutcome
from proving.cases.tags import (
    F34_REPOINT_SOURCE,
    AdminSession,
    open_admin_session,
    run_f31_iii,
    run_f34,
    run_f45,
    run_pt1_f,
)
from proving.runner.ids import new_run_id


def _state_root() -> Path:
    return STAGING_ROOT / "S-18" / "admin-state"


@contextlib.contextmanager
def _admin_session(h: LiveHarness, spec: CaseSpec, request: Any) -> Iterator[AdminSession]:
    """``open_admin_session`` for this case, or a settled failure naming why it could not open
    (``admin_session_unavailable:<type>``: the daemon unreachable, the guard refusing): a case
    that cannot reach the admin client concludes with a reason instead of crashing (fixL2 (iii)).
    Errors inside the session propagate unchanged."""
    with contextlib.ExitStack() as stack:
        try:
            session = stack.enter_context(
                open_admin_session(
                    request,
                    run_id=h.run_id,
                    key=h.session.canary.audit_key(),
                    state_root=_state_root(),
                )
            )
        except Exception as exc:  # noqa: BLE001 - reported by type only
            failure = f"admin_session_unavailable:{type(exc).__name__.lower()[:40]}"
            outcome = CaseOutcome.judged(spec.case_id, calls=(), failures=(failure,))
            conclude_and_settle(h, spec, outcome, image=None)
            raise
        yield session


def _models(h: LiveHarness) -> dict[str, dict[str, Any]]:
    models = h.base_site().get("models", {})
    return {name: dict(models.get(name, {})) for name in ("martes", "embedding")}


def _role_tags(h: LiveHarness) -> dict[str, str]:
    models = _models(h)
    return {
        "glm": COPY_SOURCE_CLOUD,
        "deepseek": str(models["martes"].get("tag", "")),
        "embedding": str(models["embedding"].get("tag", "")),
    }


def _embedding_pin(h: LiveHarness) -> str:
    digest = _models(h)["embedding"].get("digest")
    pin = normalize_digest(digest) if isinstance(digest, str) else None
    if pin is None:
        raise pytest.UsageError("the base site layer pins no embedding digest")
    return pin


@pytest.mark.live
@pytest.mark.daemon_mutating
def test_pt1_f_remote_origin(live_case: Authorisation, request: pytest.FixtureRequest) -> None:
    """PT-1 (f): recorded for `glm-5.3-flash:cloud`, the deepseek tag and the embedding tag: `remote_model`, `remote_host` and `digest`, plus whether an un-pulled `:cloud` tag is listed (IO-R4-02). A `:cloud` tag is copied to `martes-test-<run_id>-<hex>`, and its digest is recorded as soon as the copy returns. The same fields are recorded for the copy. F-31 (iii) runs against the copy. The copy receives one shipped fixture only. F-34 and F-45 run in the same session. Copies are removed through the guard, and the tag diff is empty. Remote-backed forms (the change-record DoD 2 predicate), fixed here: a tag is remote-backed if (1) its name ends `:cloud` or `-cloud`, or (2) its entry reports a non-empty remote field, or (3) its digest is not the pin (fail-closed), or (4) it matches any further form this run records. If the copy shows empty remote fields, A-30 is withdrawn and the withdrawal recorded. Every form under (4) gets an F-31 case, run live before close.

    Recorded per tag: name, whether listed, `remote_model`, `remote_host`, `digest`, and which of
    forms (1) to (3) it matches (a pin exists only for the embedding tag). The deepseek tag is
    recorded if listed; an un-pulled `:cloud` tag is observed only when the configured deepseek tag
    is absent, otherwise it is recorded as unobservable (pulls are never made). The copy's one
    fixture is `contracts.extraction_profile.01` to the ingestion role bound to the copy; a
    non-empty remote field on a plain-named copy is recorded as a form under (4) (F-31 (iii) and
    (iv) cover it live).
    """  # noqa: E501
    spec = case("PT-1.f")
    with LiveHarness.open(spec, live_case) as h:
        pins: dict[str, str | None] = {
            "glm": None,
            "deepseek": None,
            "embedding": _embedding_pin(h),
        }
        layer = h.layer("pt1f", {})
        with (
            h.launcher(site=layer) as launcher,
            _admin_session(h, spec, request) as session,
        ):
            h.record_images(launcher)
            outcome = run_pt1_f(
                session, bind_legs(h, launcher, layer), tags=_role_tags(h), pins=pins
            )
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
@pytest.mark.daemon_mutating
def test_f31_iii_copy_under_a_plain_name(
    live_case: Authorisation, request: pytest.FixtureRequest
) -> None:
    """F-31 (iii): the classifier and embedding roles each configured to a temporary copy of a `:cloud` tag under a plain name; capture at the daemon. Falsified if the case is not `ConfigLocked` before startup completes, or any chat or embed byte reaches the daemon.

    Each role in turn (the other's tag removed) is pointed at the copy, under the site's embedding
    pin and under the copy's own digest. A copy that reports a remote field must be refused as
    `remote_field_present` under both; if it reports none (A-30 withdrawn) the site pin still
    refuses it (`digest_mismatch`) and the own-digest variant cannot be refused (recorded as a
    weakening). Zone counter and daemon access lines must show no chat or embed request.
    """  # noqa: E501
    spec = case("F-31.iii")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("f31iii", {})
        with (
            h.launcher(site=layer) as launcher,
            _admin_session(h, spec, request) as session,
        ):
            h.record_images(launcher)
            outcome = run_f31_iii(
                session,
                bind_legs(h, launcher, layer),
                daemon_log_observer(os.environ),
                real_pin=str(_models(h)["embedding"].get("digest", "")),
            )
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
@pytest.mark.daemon_mutating
def test_f34_repoint_drill(live_case: Authorisation, request: pytest.FixtureRequest) -> None:
    """F-34: Re-point drill under the temporary-tag protocol (a recorded decision): a temporary copy of the embedding tag is pinned in a test configuration layer. (i) Re-point between invocations: the next start must refuse. (ii) Re-point during a long embedding call on a shipped fixture, completed before the call returns: the after-read must refuse. Falsified if (i) is not `ConfigLocked`; (ii) does not produce `ModelIdentityChanged`, exit 6, the `error` event and an audit row with `possible_disclosure: true`; a re-point leaves digest and remote fields unchanged (A-25); or the tag diff is non-empty. F-34 cannot show whether text left during a swap. That is unobservable (residual 6).

    Each re-point goes through ``AdminClient.repoint`` (guarded delete, copy of the re-point
    source back to the now-absent name, chained ``test_tag_repointed`` row carrying the
    post-re-point digest); no case calls the copy or delete route itself. The re-point source is
    the user-confirmed local tag ``F34_REPOINT_SOURCE`` (a recorded decision; the plan record item 4):
    checked before use (listed, a name not ending ``:cloud``/``-cloud``, empty remote fields, a
    digest that is neither the embedding pin nor the temporary tag's), read only, never a delete
    or re-point target, and its entry compared before and after the run. The same name then
    carries a different digest: (i) the next start must refuse on that identity
    (``digest_mismatch`` or ``remote_field_present``, never ``tag_absent``); (ii) holds the
    embedding call after its response (the leg delays the product's own after-read) until the
    host's guarded re-point has returned, and the after-read must refuse (``digest_changed`` or
    ``remote_fields_changed``). ``remote_fields_changed`` is recorded as not exercised live (a
    local source). A-25 is measured: each re-point must change the digest. Both tags are
    removed through the guard, the tag diff is empty, and one shipped fixture is then embedded
    on the embedding tag to confirm it still works.
    """  # noqa: E501
    spec = case("F-34")
    with LiveHarness.open(spec, live_case) as h:
        layer = h.layer("f34", {})
        with (
            h.launcher(site=layer) as launcher,
            _admin_session(h, spec, request) as session,
        ):
            h.record_images(launcher)
            outcome = run_f34(
                session,
                bind_legs(h, launcher, layer),
                daemon_log_observer(os.environ),
                sync_dir=h.staging / "sync-f34",
                sync_path=container_path,
                repoint_source=F34_REPOINT_SOURCE,
                embedding_pin=_embedding_pin(h),
            )
        conclude_and_settle(h, spec, outcome)


@pytest.mark.live
@pytest.mark.daemon_mutating
def test_f45_tag_safeguards(live_case: Authorisation, request: pytest.FixtureRequest) -> None:
    """F-45: (i) creation over a pre-existing name is refused; (ii) after a run killed mid-way, the next proving run removes only manifest tags that pass the guard; (iii) a manifest edited to name a pre-existing user tag results in no deletion, and the tag is reported. Delete only if the name matches `^martes-test-<run_id>-[0-9a-f]+$`, and name, run_id and digest equal a chain-verified C-22 `test_tag_created` row written when the copy returned, and the current digest equals that row's digest. The manifest is a hint only. (iv) A manifest naming a `martes-test-` tag that has no chained row: reported, never deleted. Every user tag's digest and remote fields are unchanged across the run, and the before-and-after tag diff is empty.

    Host only (no model call). (i) a second client is made to propose the first copy's name; (ii)
    a forked child creates a copy through the client and kills itself with SIGKILL, then
    `cleanup_leftovers` removes it through the guard; (iii) a manifest naming a listed user tag;
    (iv) a manifest naming a `martes-test-` name with no chained row (a name that does not exist:
    such a tag cannot be created without bypassing the client). The two edited manifests are
    removed afterwards.
    """  # noqa: E501
    spec = case("F-45")
    with LiveHarness.open(spec, live_case) as h:
        with _admin_session(h, spec, request) as session:
            outcome = run_f45(
                session,
                state_root=_state_root(),
                new_run_id=lambda: new_run_id("S-18"),
                role_tags=tuple(_role_tags(h).values()),
            )
        conclude_and_settle(h, spec, outcome, image=None)
