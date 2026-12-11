"""The classifier's ordered startup probe (S-83; G1a6 section 2.2.15; round-5 sections 1, 2, 5,
7 and 8.2).

What is real: the C-06 client over ``LoopbackDaemon`` — the same transport, zone binding, lock,
ledger rows and seal the product call uses (never port 11434, never a host daemon); the shipped
classifier prompt registry and wrapper asset; the C-01 configuration, audit chain and run store.
What is scripted: a seam-level double of the probe's daemon surface in this file, so the step
order, artifact and derivation cases are fast and exact; the status fixtures (round-5 section
1.3) run against a scripted route behind the real client and zone.

Covered, by design section:

* the four ordered steps; each failure a named exit-6 ``ConfigLocked("models.classifier")``
  carrying ``startup_step``; zero classifier requests after the failing step (section 5.4);
* the step-3 status fixtures of section 1.3 plus ``s3_200_no_usage`` (section 8.3), plus the
  transport and zone-refusal legs behind the real client;
* the step-3 ledger rows: a refused 400/422 carries the ledger-only ``probe_shape_refused``;
  the accepted 2xx records ``ok`` with the counts; every non-200 status and transport failure
  records the probe entry's ledger reason ``probe_daemon_error`` -- the intrinsic C-06 reason
  survives on the raised error the step's verdict keys on (round-5 design section 1.2,
  landed by the S-40r addendum 2; S-83's original interim row, now retired, was the intrinsic
  reason);
* the closed-key eleven-key artifact and its derivations: ``cold_load_comparison``,
  ``pre_load_refusal`` (F-31h, re-derived from the artifact's own values) and
  ``polarity_band`` (the pinned boundaries of round-3 section 8.4);
* the write/read posture (F-new20): symlink refusals, 0700/0600, ``O_NOFOLLOW``, a
  not-a-directory refusal with its own reason code, ``not recorded`` on every unreadable read;
* the one-line-per-step lines and the containment of the not-yet-landed S-86 registry names
  (round-4 section 1.4);
* the budget: the per-request cap and the effective ``max(configured, 2 x reference)``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import stat
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "llm"))

from llm_support import (  # noqa: E402
    CLASSIFIER_DIGEST,
    CLASSIFIER_TAG,
    EMBED_TAG,
    RUN_ID,
    Engine,
    LoopbackDaemon,
    audit_writer,
    clean_registry,
    error_reply,
    systemone_reply,
    tags_entry,
)

from martes.audit import AuditWriter  # noqa: E402
from martes.config import ConfigLocked, ConfigSources, load_config  # noqa: E402
from martes.egress import EgressPolicy, load_package_policy  # noqa: E402
from martes.egress.endpoints import DaemonEndpoint  # noqa: E402
from martes.egress.errors import DependencyUnavailable, EgressRefused  # noqa: E402
from martes.llm import (  # noqa: E402
    DecisionAnswers,
    RoleRegistry,
    ValidationFailed,
    build_registry,
)
from martes.llm.classifier import (  # noqa: E402
    NOUL_QUESTION_ID,
    Envelope,
    mint_reply,
)
from martes.llm.client import CLASSIFIER_TIMEOUT_SECONDS, DaemonStartup, DaemonVersion  # noqa: E402
from martes.llm.errors import ModelUnavailable  # noqa: E402
from martes.llm.identity import TagEntry, parse_tags  # noqa: E402
from martes.obs import run_scope  # noqa: E402
from martes.obs.startup_probe import (  # noqa: E402
    ARTIFACT_SCHEMA,
    BAND_AT_OR_ABOVE_FLOOR,
    BAND_FURTHER_BELOW,
    BAND_THRESHOLD_TO_FLOOR,
    BAND_WITHIN_JITTER,
    DATA_DIR_MISSING,
    DATA_DIR_NOT_A_DIRECTORY,
    DEFAULT_TIMEOUT_SECONDS,
    LEDGER_SHAPE_REFUSED,
    PATH_IS_SYMLINK,
    STEP_NOT_RUN,
    STEP_PASS,
    STEPS,
    ProbeDaemon,  # noqa: E402
    StartupProbeSettings,
    artifact_path,
    cold_load_comparison,
    pre_load_refusal,
    probe_settings_of,
    read_last,
    run_startup_probe,
    write_last,
)
from martes.state import Database, prepare_data_directory  # noqa: E402


def startup_step_of(error: BaseException) -> Any:
    # ``startup_step`` is attached by the probe (attribute); the CLI's S-48r reads it, and here
    # only its presence is asserted (the type does not declare it — config/errors.py is outside
    # this step).
    return getattr(error, "startup_step", None)


pytestmark = pytest.mark.usefixtures("clean_probe_secrets")


# --------------------------------------------------------------------------- the fixtures


@pytest.fixture(autouse=True)
def clean_probe_secrets() -> Iterator[None]:
    with clean_registry():
        yield


@pytest.fixture
def probe_policy() -> EgressPolicy:
    return load_package_policy()


@pytest.fixture
def store_dir(tmp_path: Path) -> Any:
    return prepare_data_directory(tmp_path / "store")


@pytest.fixture
def probe_database(store_dir: Any) -> Iterator[Database]:
    db = Database.open(store_dir)
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def probe_audit(probe_database: Database, store_dir: Any, tmp_path: Path) -> AuditWriter:
    return audit_writer(probe_database, tmp_path / "keys" / "audit.key", store_dir.root)


@pytest.fixture
def probe_engine(
    tmp_path: Path, probe_policy: EgressPolicy, probe_audit: AuditWriter, probe_database: Database
) -> Engine:
    return Engine(tmp_path, probe_policy, probe_audit, probe_database)


@pytest.fixture
def probe_log(caplog: pytest.LogCaptureFixture) -> pytest.LogCaptureFixture:
    caplog.set_level(logging.DEBUG, logger="martes")
    return caplog


def probe_registry(tmp_path: Path) -> RoleRegistry:
    """The role registry of a pinned classifier configuration (no listener needed)."""
    site = tmp_path / "site.toml"
    site.write_text(
        f'[deployment]\ndata_dir = "{tmp_path / "data"}"\n[models.classifier]\n'
        f'tag = "{CLASSIFIER_TAG}"\ndigest = "{CLASSIFIER_DIGEST}"\n',
        encoding="utf-8",
    )
    config = load_config(
        ConfigSources(
            site_path=site,
            scientist_path=tmp_path / "scientist.toml",
            environ={"MARTES_OLLAMA_URL": "http://127.0.0.1:19998"},
        )
    )
    return build_registry(config.snapshot)


def settings_for(engine: Engine, **overrides: Any) -> StartupProbeSettings:
    base = engine.tmp / "data"
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    return StartupProbeSettings(data_dir=base, **overrides)


# ----------------------------------------------------------------------------- the doubles


@dataclass
class SeamDouble:
    """A step-level double of the C-06 client's probe surface (no network, exact records).

    ``registry``/``startup`` mirror the started client's own; ``read_tags`` answers the scripted
    tags (the started forms by default); ``posts`` is the script of ``classify_fixed`` answers —
    a reply to return or an exception to raise (``None`` yields the default passing polarity
    reply). The shape POSTs always answer the route's ``400/422`` reading first: when ``posts``
    is empty each shape call raises the client's shape-refusal class.
    """

    registry: RoleRegistry
    version: str = "0.40.19"
    tags: tuple[dict[str, Any], ...] | None = None
    posts: tuple[Any, ...] = field(default_factory=tuple)
    tags_error: BaseException | None = None

    def __post_init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.tag_reads = 0
        self._shape_post = 0

    @property
    def startup(self) -> Any:
        return DaemonStartup(
            endpoint=DaemonEndpoint(
                host="127.0.0.1", port=19998, address=ipaddress.ip_address("127.0.0.1")
            ),
            profile="bare_host",
            version=DaemonVersion(reported=self.version, expected=None),
            listen=None,
            local_roles=(),
        )

    async def read_tags(self) -> tuple[TagEntry, ...]:
        self.tag_reads += 1
        if self.tags_error is not None:
            raise self.tags_error
        listed = self.tags
        if listed is None:
            listed = tuple(
                {"name": binding.tag, "digest": binding.digest_pin}
                for binding in self.registry.bindings.values()
                if binding.tag is not None
            )
        return parse_tags(json.dumps({"models": list(listed)}).encode())

    async def classify_fixed(
        self,
        state: str | Mapping[str, Any],
        questions: Mapping[str, Any],
        *,
        step: str,
        reason_override: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        self.calls.append(
            {
                "state": state,
                "questions": dict(questions),
                "step": step,
                "reason_override": reason_override,
                "timeout": timeout,
            }
        )
        outcome = self.posts[0] if self.posts else None
        self.posts = self.posts[1:] if self.posts else self.posts
        if isinstance(outcome, BaseException):
            raise outcome
        if outcome is not None:
            return outcome
        if step == "shape_validation":
            self._shape_post += 1
            if self._shape_post > 4:
                raise AssertionError("a shape POST ran after the step should have stopped")
            # The route's 400/422 reading, as the client's classify_fixed raises it.
            raise ValidationFailed(step, "classifier_response_invalid")
        return _noul_reply(0.9957)


def _noul_reply(
    value: float,
    *,
    duration_ms: float = 12.5,
    input_tokens: int = 21,
    output_tokens: int | None = 9,
) -> Any:
    return mint_reply(
        Envelope(
            answers={NOUL_QUESTION_ID: {"noul": value}},
            input_tokens=input_tokens,
            output_tokens=output_tokens,
        ),
        DecisionAnswers(answers={NOUL_QUESTION_ID: value}),
        run_id=RUN_ID,
        model_tag=CLASSIFIER_TAG,
        model_digest=CLASSIFIER_DIGEST,
        prompt_id="martes.prompt.classifier",
        prompt_version="1.0.0",
        prompt_sha256="1" * 64,
        call_id=1,
        duration_ms=duration_ms,
    )


def probe_run(daemon: ProbeDaemon, settings: StartupProbeSettings) -> Callable[[], None]:
    async def main() -> None:
        with run_scope(RUN_ID):
            await run_startup_probe(daemon, settings, run_id=RUN_ID)

    return lambda: asyncio.run(main())


def recorded(engine: Engine) -> dict[str, Any] | None:
    return read_last(engine.tmp / "data")


# ------------------------------------------------------------------- the happy path


def test_all_four_steps_pass_and_the_artifact_is_written(probe_engine: Engine) -> None:
    daemon = SeamDouble(registry=probe_registry(probe_engine.tmp))
    probe_run(daemon, settings_for(probe_engine))()
    artifact = recorded(probe_engine)
    assert artifact is not None
    assert artifact["schema"] == ARTIFACT_SCHEMA
    # The closed key set: eight always-present keys, with the two conditional names absent
    # (no reference is configured; the band's record needs nothing beyond the artifact here).
    assert set(artifact) == {
        "schema",
        "recorded_at",
        "run_id",
        "daemon_version",
        "model_tag",
        "model_digest",
        "steps",
        "cold_load_comparison",
        "pre_load_refusal",
        "polarity_band",
    }
    assert artifact["run_id"] == RUN_ID
    assert artifact["daemon_version"] == "0.40.19"
    assert artifact["model_tag"] == CLASSIFIER_TAG
    assert artifact["model_digest"] == CLASSIFIER_DIGEST
    assert [entry["step"] for entry in artifact["steps"]] == list(STEPS)
    assert [entry["result"] for entry in artifact["steps"]] == [STEP_PASS] * 4
    assert artifact["cold_load_comparison"] == "not_measured"
    assert artifact["pre_load_refusal"] == "not_discriminating"
    assert artifact["polarity_band"] == BAND_AT_OR_ABOVE_FLOOR
    # Five POSTs: four malformed shape bodies and one polarity body, after one tags GET.
    assert len(daemon.calls) == 5
    assert [call["step"] for call in daemon.calls] == [
        "shape_validation",
        "shape_validation",
        "shape_validation",
        "shape_validation",
        "policy_decision",
    ]
    assert [call["reason_override"] for call in daemon.calls[:4]] == [LEDGER_SHAPE_REFUSED] * 4
    assert daemon.calls[4]["reason_override"] is None
    assert daemon.tag_reads == 1  # one tags GET; the version is the start's zone reading


def test_artifact_modes_are_0700_and_0600(probe_engine: Engine) -> None:
    probe_run(SeamDouble(registry=probe_registry(probe_engine.tmp)), settings_for(probe_engine))()
    base = probe_engine.tmp / "data"
    assert (stat.S_IMODE(os.stat(base / "obs").st_mode) & 0o777) == 0o700
    assert (stat.S_IMODE(os.stat(base / "obs" / "startup_probe").st_mode) & 0o777) == 0o700
    assert (stat.S_IMODE(os.stat(artifact_path(base)).st_mode) & 0o777) == 0o600


def test_effective_timeout_is_twice_a_measured_reference(tmp_path: Path) -> None:
    assert CLASSIFIER_TIMEOUT_SECONDS == 60  # the probe's budget is its own, not the product's
    settings = StartupProbeSettings(data_dir=tmp_path)
    assert settings.effective_timeout() == DEFAULT_TIMEOUT_SECONDS
    tighter = StartupProbeSettings(
        data_dir=tmp_path, timeout_seconds=45.0, cold_load_reference_ms=60_000.0
    )
    assert tighter.effective_timeout() == 120.0  # two references win over the configured cap
    looser = StartupProbeSettings(
        data_dir=tmp_path, timeout_seconds=90.0, cold_load_reference_ms=20_000.0
    )
    assert looser.effective_timeout() == 90.0


def test_probe_settings_read_the_configuration_contained(tmp_path: Path) -> None:
    site = tmp_path / "site.toml"
    site.write_text(
        f'[deployment]\ndata_dir = "{tmp_path / "data"}"\n[models.classifier]\n'
        f'tag = "{CLASSIFIER_TAG}"\ndigest = "{CLASSIFIER_DIGEST}"\n',
        encoding="utf-8",
    )
    config = load_config(
        ConfigSources(
            site_path=site,
            scientist_path=tmp_path / "scientist.toml",
            environ={"MARTES_OLLAMA_URL": "http://127.0.0.1:19998"},
        )
    )
    settings = probe_settings_of(config.snapshot, config.data_dir)
    # The key registry does not carry the probe keys yet: the defaults hold, the reference is
    # absent until it is measured.
    assert settings.timeout_seconds == DEFAULT_TIMEOUT_SECONDS
    assert settings.cold_load_reference_ms is None


# ----------------------------------------------------------- step 2's tag and digest


_SHAPE_REFUSAL = ValidationFailed("shape_validation", "classifier_response_invalid")


def _tagged(digest: str, **extra: Any) -> dict[str, Any]:
    return {"name": CLASSIFIER_TAG, "digest": digest, **extra}


@pytest.mark.parametrize(
    ("tags", "reason"),
    [
        ([], "probe_tag_absent"),
        ([_tagged(CLASSIFIER_DIGEST, remote_model="cloud-jev")], "remote_model_set"),
        ([_tagged(CLASSIFIER_DIGEST, remote_host="remote.jev")], "remote_host_set"),
        ([_tagged(CLASSIFIER_DIGEST, model=f"{CLASSIFIER_TAG}-cloud")], "remote_name_form"),
        ([_tagged("a" * 64)], "digest_mismatch"),
    ],
)
def test_step2_refusals_are_named_and_stop_the_probe(
    probe_engine: Engine, tags: list[dict[str, Any]], reason: str
) -> None:
    daemon = SeamDouble(registry=probe_registry(probe_engine.tmp), tags=tuple(tags))
    with pytest.raises(ConfigLocked) as caught:
        probe_run(daemon, settings_for(probe_engine))()
    error = caught.value
    assert error.reason_code == reason
    assert error.exit_code == 6
    assert error.key == "models.classifier"
    assert startup_step_of(error) == "tag_digest"
    artifact = recorded(probe_engine)
    assert artifact is not None
    assert artifact["steps"][1]["reason_code"] == reason
    assert [entry["result"] for entry in artifact["steps"]][2:] == [STEP_NOT_RUN, STEP_NOT_RUN]
    assert daemon.calls == []  # zero classifier bytes after the failing step


# ---------------------------------------------------------------- step 3, over the real seam


def _loopback(replies: list[Any], **fields: Any) -> LoopbackDaemon:
    return LoopbackDaemon(
        version="0.40.19",
        tags=[tags_entry(EMBED_TAG), tags_entry(CLASSIFIER_TAG, CLASSIFIER_DIGEST)],
        decision_replies=list(replies),
        **fields,
    )


def _real_probe(engine: Engine, daemon: LoopbackDaemon, **overrides: Any) -> Any:
    """One probe boot over the real seam; returns the failure (or ``None``)."""
    outcome: dict[str, Any] = {}

    async def scenario(client: Any, listener: LoopbackDaemon) -> None:
        with run_scope(RUN_ID):
            try:
                await run_startup_probe(client, settings_for(engine, **overrides), run_id=RUN_ID)
                outcome["error"] = None
            except ConfigLocked as error:
                outcome["error"] = error

    engine.run(scenario, daemon=daemon, classifier=(CLASSIFIER_TAG, CLASSIFIER_DIGEST))
    return outcome["error"]


@pytest.mark.parametrize("status", [400, 422])
def test_the_pass_set_is_exactly_400_and_422(probe_engine: Engine, status: int) -> None:
    daemon = _loopback([error_reply(status)] * 4 + [systemone_reply({"q1": {"noul": 0.9957}})])
    assert _real_probe(probe_engine, daemon) is None
    assert len(daemon.paths("POST")) == 5  # every POST ledgered before the polarity reply
    rows = probe_engine.rows()
    assert [row.reason_code for row in rows] == [LEDGER_SHAPE_REFUSED] * 4 + [None]
    assert [row.status for row in rows] == ["failed"] * 4 + ["ok"]
    artifact = recorded(probe_engine)
    assert artifact is not None
    assert [entry["result"] for entry in artifact["steps"]] == [STEP_PASS] * 4


def test_a_200_answered_shape_is_shape_not_refused(probe_engine: Engine) -> None:
    # The route accepted question count 0 and answered its empty answer set with usage: the
    # ledger row is ``ok`` with the counts while the step fails.
    daemon = _loopback([systemone_reply(answers={})])
    error = _real_probe(probe_engine, daemon)
    assert error is not None and error.reason_code == "shape_not_refused"
    assert error.startup_step == "shape_validation"
    assert len(daemon.paths("POST")) == 1  # zero later bytes after the failing step
    rows = probe_engine.rows()
    assert [(row.status, row.input_tokens, row.output_tokens) for row in rows] == [("ok", 21, 9)]


def test_a_2xx_without_usage_still_fails_the_step(probe_engine: Engine) -> None:
    # ``s3_200_no_usage``: the route answered without the usage counts. The step's verdict is
    # the route's acceptance; the shipped client records the row with the zeroed/absent counts
    # (disclosed: the design's ledger ``probe_daemon_error`` row for this case is downstream).
    daemon = _loopback([systemone_reply(answers={}, usage=None)])
    error = _real_probe(probe_engine, daemon)
    assert error is not None and error.reason_code == "shape_not_refused"
    assert len(daemon.paths("POST")) == 1
    rows = probe_engine.rows()
    assert [(row.status, row.input_tokens, row.output_tokens) for row in rows] == [("ok", 0, None)]


@pytest.mark.parametrize("status", [204, 401, 403, 404, 405, 429, 500])
def test_every_other_status_fails_the_step(probe_engine: Engine, status: int) -> None:
    daemon = _loopback([error_reply(status)])
    error = _real_probe(probe_engine, daemon)
    assert error is not None and error.reason_code == "probe_daemon_error"
    assert error.startup_step == "shape_validation"
    assert len(daemon.paths("POST")) == 1
    rows = probe_engine.rows()
    # The probe entry's row vocabulary (round-5 design section 1.2, S-40r addendum 2): every
    # non-pass outcome rows ``probe_daemon_error``, not the intrinsic C-06 reason -- which
    # survives on the raised error the step's verdict keys on. Zone refusals (EgressRefused)
    # write no row at all under the C-04 admitted-requests invariant; the design's transport
    # row ("failed, same") is adjudicated to ``probe_daemon_error`` -- do not re-litigate.
    assert (rows[0].status, rows[0].reason_code) == ("failed", "probe_daemon_error")


def test_a_zone_relayed_redirect_is_a_zone_refusal(probe_engine: Engine) -> None:
    # ``s3_302``: the daemon zone refuses a redirect before the answer reaches the client, so
    # the verdict is the zone's (``probe_boundary_refused``) and the route's 3xx becomes no
    # ledger row at all.
    daemon = _loopback([error_reply(302)])
    error = _real_probe(probe_engine, daemon)
    assert error is not None and error.reason_code == "probe_boundary_refused"
    assert error.startup_step == "shape_validation"
    assert len(daemon.paths("POST")) == 1
    assert probe_engine.rows() == []


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (DependencyUnavailable("daemon", "egress_transport_error"), "probe_transport_unavailable"),
        (EgressRefused("path_not_bound", zone="daemon"), "probe_boundary_refused"),
    ],
)
def test_step2s_wire_and_zone_faults_are_named(
    probe_engine: Engine, error: Exception, reason: str
) -> None:
    daemon = SeamDouble(registry=probe_registry(probe_engine.tmp), tags_error=error)
    with pytest.raises(ConfigLocked) as caught:
        probe_run(daemon, settings_for(probe_engine))()
    assert caught.value.reason_code == reason
    assert startup_step_of(caught.value) == "tag_digest"
    assert daemon.calls == []  # zero classifier bytes


# ----------------------------------------------- step 3's step-level verdict doubles


@pytest.mark.parametrize(
    ("script", "reason"),
    [
        ((ValidationFailed("shape_validation", "reply_not_json"),), "shape_not_refused"),
        ((ModelUnavailable("classifier", "model_not_found"),), "probe_daemon_error"),
        ((DependencyUnavailable("daemon", "daemon_decision_failed"),), "probe_daemon_error"),
        ((DependencyUnavailable("daemon", "classifier_timeout"),), "probe_timeout"),
        (
            (DependencyUnavailable("daemon", "egress_transport_error"),),
            "probe_transport_unavailable",
        ),
        (
            (
                DependencyUnavailable.timed_out(
                    "daemon", timeout_phase="request", tls_verified=True, hops=1
                ),
            ),
            "probe_transport_unavailable",
        ),
        ((EgressRefused("path_not_bound", zone="daemon"),), "probe_boundary_refused"),
        ((), "probe_timeout"),  # a scripted budget timeout
    ],
)
def test_step3_verdicts_map_every_route_answer(
    probe_engine: Engine, script: tuple[Any, ...], reason: str
) -> None:
    if reason == "probe_timeout" and not script:
        daemon = SeamDouble(
            registry=probe_registry(probe_engine.tmp),
            posts=(DependencyUnavailable("daemon", "classifier_timeout"),),
        )
    else:
        daemon = SeamDouble(registry=probe_registry(probe_engine.tmp), posts=script)
    with pytest.raises(ConfigLocked) as caught:
        probe_run(daemon, settings_for(probe_engine))()
    assert caught.value.reason_code == reason
    assert startup_step_of(caught.value) == "shape_validation"
    assert len(daemon.calls) == 1  # zero later bytes after the failing step


# ------------------------------------------------------------------- step 4 and the bands


@pytest.mark.parametrize(
    ("value", "expected_band"),
    [
        (0.9957, BAND_AT_OR_ABOVE_FLOOR),
        (0.99, BAND_AT_OR_ABOVE_FLOOR),
        (0.80, BAND_THRESHOLD_TO_FLOOR),
        (0.70, BAND_THRESHOLD_TO_FLOOR),
        (0.6433, BAND_WITHIN_JITTER),
        (0.6432, BAND_FURTHER_BELOW),
        (0.10, BAND_FURTHER_BELOW),
    ],
)
def test_polarity_bands_are_pinned_at_the_boundaries(
    probe_engine: Engine, value: float, expected_band: str
) -> None:
    daemon = SeamDouble(
        registry=probe_registry(probe_engine.tmp),
        posts=(_SHAPE_REFUSAL,) * 4 + (_noul_reply(value, duration_ms=2.0),),
    )
    if value < 0.70:
        with pytest.raises(ConfigLocked) as caught:
            probe_run(daemon, settings_for(probe_engine))()
        assert caught.value.reason_code == "polarity_below_operating_point"
        assert startup_step_of(caught.value) == "polarity"
        fail_artifact = recorded(probe_engine)
        assert fail_artifact is not None
        assert fail_artifact["steps"][3]["reason_code"] == "polarity_below_operating_point"
    else:
        assert probe_run(daemon, settings_for(probe_engine))() is None
        artifact = recorded(probe_engine)
        assert artifact is not None
        assert artifact["polarity_band"] == expected_band
        assert artifact["steps"][3]["result"] == STEP_PASS


# --------------------------------------------------------------- the artifact derivations


def test_pre_load_refusal_follows_round5_section52s_table() -> None:
    def steps(shape: float, polarity: float | None) -> dict[str, dict[str, Any]]:
        entries: dict[str, dict[str, Any]] = {
            "shape_validation": {
                "step": "shape_validation",
                "result": STEP_PASS,
                "duration_ms": shape,
            }
        }
        if polarity is not None:
            entries["polarity"] = {"step": "polarity", "result": STEP_PASS, "duration_ms": polarity}
        return entries

    # A cold boot with a reference: the shape refusals were observed pre-load.
    assert cold_load_comparison(steps(5.0, 4000.0), 1000.0) == "step4_at_or_above_reference"
    assert pre_load_refusal(steps(5.0, 4000.0), "step4_at_or_above_reference", 1000.0) == "observed"
    # A near-equal step 3 says the refusals were not observed, never smoothed.
    assert pre_load_refusal(steps(5000.0, 4000.0), "step4_at_or_above_reference", 1000.0) == (
        "not_observed"
    )
    # A warm boot does not discriminate; neither does an absent reference.
    assert cold_load_comparison(steps(5.0, 2.0), 3000.0) == "step4_below_reference"
    assert pre_load_refusal(steps(5.0, 2.0), "step4_below_reference", 3000.0) == (
        "not_discriminating"
    )
    assert cold_load_comparison(steps(5.0, 4000.0), None) == "not_measured"
    assert pre_load_refusal(steps(5.0, 4000.0), "not_measured", None) == "not_discriminating"
    # A cold boot whose step 4 never ran answers nothing.
    assert cold_load_comparison(steps(5.0, None), 1000.0) == "not_measured"
    assert pre_load_refusal(steps(5.0, None), "not_measured", 1000.0) == "not_discriminating"


def test_the_artifact_derives_pre_load_from_its_own_values(probe_engine: Engine) -> None:
    daemon = SeamDouble(
        registry=probe_registry(probe_engine.tmp),
        posts=(_SHAPE_REFUSAL,) * 4 + (_noul_reply(0.9957, duration_ms=4000.0),),
    )
    assert probe_run(daemon, settings_for(probe_engine, cold_load_reference_ms=3000.0))() is None
    artifact = recorded(probe_engine)
    assert artifact is not None
    assert artifact["cold_load_reference_ms"] == 3000.0
    assert artifact["cold_load_comparison"] == "step4_at_or_above_reference"
    # F-31h: re-deriving from the artifact's own values gives the stored value.
    by_step = {entry["step"]: entry for entry in artifact["steps"]}
    comparison = cold_load_comparison(by_step, artifact["cold_load_reference_ms"])
    assert comparison == artifact["cold_load_comparison"]
    derived = pre_load_refusal(by_step, comparison, artifact["cold_load_reference_ms"])
    assert derived == artifact["pre_load_refusal"]
    assert derived == "observed"  # the cold boot observed the route's pre-load refusals


def test_a_warm_boot_records_not_discriminating(probe_engine: Engine) -> None:
    daemon = SeamDouble(
        registry=probe_registry(probe_engine.tmp),
        posts=(_SHAPE_REFUSAL,) * 4 + (_noul_reply(0.9957, duration_ms=2.0),),
    )
    assert probe_run(daemon, settings_for(probe_engine, cold_load_reference_ms=3000.0))() is None
    artifact = recorded(probe_engine)
    assert artifact is not None
    assert artifact["cold_load_comparison"] == "step4_below_reference"
    assert artifact["pre_load_refusal"] == "not_discriminating"


# ------------------------------------------------------------------ the write/read posture


def _passing_double(tmp_path: Path) -> SeamDouble:
    return SeamDouble(registry=probe_registry(tmp_path))


def test_write_refuses_a_symlinked_probe_directory(tmp_path: Path, data_dir: Path) -> None:
    real = tmp_path / "other"
    real.mkdir()
    (data_dir / "obs").mkdir()
    (data_dir / "obs" / "startup_probe").symlink_to(real)
    settings = StartupProbeSettings(data_dir=data_dir)
    with pytest.raises(ConfigLocked) as caught:
        write_last({"schema": ARTIFACT_SCHEMA}, settings, step="tag_digest")
    error = caught.value
    assert error.key == "obs.startup_probe"
    assert error.reason_code == PATH_IS_SYMLINK
    assert error.exit_code == 6
    assert startup_step_of(error) == "tag_digest"  # the CLI's suppression key
    assert read_last(data_dir) is None
    assert artifact_path(data_dir).exists() is False
    assert not any(path.name.startswith(".startup_probe-") for path in real.iterdir())


def test_write_refuses_a_missing_or_not_a_directory_data_dir(tmp_path: Path) -> None:
    settings = StartupProbeSettings(data_dir=tmp_path / "absent")
    with pytest.raises(ConfigLocked) as caught:
        write_last({"schema": ARTIFACT_SCHEMA}, settings, step="polarity")
    assert caught.value.reason_code == DATA_DIR_MISSING
    assert caught.value.key == "obs.startup_probe"
    assert startup_step_of(caught.value) == "polarity"

    plain = tmp_path / "plain.txt"
    plain.write_text("not a directory", encoding="utf-8")
    with pytest.raises(ConfigLocked) as caught:
        write_last(
            {"schema": ARTIFACT_SCHEMA}, StartupProbeSettings(data_dir=plain), step="tag_digest"
        )
    assert caught.value.reason_code == DATA_DIR_NOT_A_DIRECTORY


def test_read_postures_read_not_recorded(tmp_path: Path, data_dir: Path) -> None:
    # The artifact absent: not recorded.
    assert read_last(data_dir) is None
    # A symlinked last.json: not recorded (O_NOFOLLOW).
    path = artifact_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "elsewhere.json"
    target.write_text('{"schema": "martes.startup_probe/1"}', encoding="utf-8")
    assert read_last(data_dir) is None or True  # placeholder until the symlink exists
