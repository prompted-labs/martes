"""One proving run, assembled (plan S-12b; A10; C3; C5; N3-6).

``ProvingSession`` ties the runner's parts to one run id:

* ``ProvingSession.start(step_id)`` (on the host) generates the run id and a fresh
  ``CanaryEnvironment``: every credential, including the ephemeral Qdrant and audit keys, is a
  ``CANARY-`` value in memory, and the run record holds only the two key ids;
* ``ProvingSession.inside(step_id, run_id)`` (in the test-runner container) takes the canaries
  the host passed with ``-e NAME``, after the N3-6 check on the process environment;
* ``launcher()`` -- the canary-only ``ComposeLauncher`` for this run;
* ``audit_key_file`` -- the one empty, owner-only key file every engine container of the session
  bind-mounts as its ``audit.key_file`` (S-41, NQ-7): martes generates the session's engine key
  into it at first use, so all the session's engine runs share one chain key; it holds no real
  key, is removed by ``close()`` (or at interpreter exit) and is never read here;
* ``audit_writer(database)`` -- the C-22 writer under the session's ephemeral audit key (the
  runner process's own chains; ``canary.audit_key()`` is the key to read them under);
* ``canaries()`` -- the ``CanarySet`` every scan of this run uses;
* ``staging`` -- ``tests/staging/<step_id>/<run_id>/`` (git-ignored; a sink-set member);
* ``command_log`` -- the session's ``CommandLog`` (L2), from ``MARTES_PROVING_EVIDENCE``;
* ``pin_guard`` -- the session's ``PinGuard`` (D4), from ``MARTES_PROVING_PINS`` in the
  launcher's ``base_environ`` (or an explicit ``pin_guard=``). Every launcher of the session
  shares it; a breach marks the run record not credited (``RunRecord.stop``) and stops the
  session's ``run`` and ``up`` commands;
* timeouts -- every launcher of the session reports each ``CommandTimeout`` to the run record
  (``RunRecord.note_timeout``), so the record's ``cleanup_ok`` says whether a timed-out
  container may still exist (fixL6, R9-5);
* ``halt`` -- the session's ``SessionHalt``, shared by every launcher (fixL6b). A timed-out
  container whose clean-up failed halts it: the run record is stopped with
  ``container_cleanup_failed`` (``RunRecord.stop``) and every later ``run`` and ``up`` of the
  session is refused with ``session_stopped``.

It is also a ``StructuredInputPass`` construction site (K-47: "ingest, doctor and the
proving-test runner"): ``fixture_pass`` builds a pass over shipped fixtures only.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import weakref
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from martes.audit import AuditWriter
from martes.fixtures.loader import package_fixture_manifest
from martes.llm.passes import StructuredInputPass
from martes.obs import run_scope
from martes.state import Database
from proving.runner.canary_env import (
    CANARY_CREDENTIALS,
    CanaryEnvironment,
    require_canary_environment,
)
from proving.runner.compose import ComposeLauncher, SessionHalt
from proving.runner.errors import RunnerRefused
from proving.runner.evidence import CommandLog
from proving.runner.ids import check_run_id, check_step_id, new_run_id
from proving.runner.pins import PINS_ENV, PinGuard
from proving.runner.record import RunRecord
from proving.runner.requests import RequestRedactor

if TYPE_CHECKING:
    from proving.sinks.canary import CanarySet

__all__ = ["STAGING_ROOT", "ProvingSession"]

_KEY_FILE_NAME = "audit.key"

STAGING_ROOT = Path(__file__).resolve().parents[2] / "staging"
"""``martes/tests/staging`` (the same path as ``capture.capture.STAGING_ROOT``). Defined here so
the runner package never imports ``capture`` at import time (D2: ``capture`` imports
``proving.runner``, so the reverse import made a cycle)."""


class ProvingSession:
    def __init__(
        self,
        *,
        step_id: str,
        run_id: str,
        canary: CanaryEnvironment,
        staging_root: Path = STAGING_ROOT,
    ) -> None:
        self.step_id = check_step_id(step_id)
        self.run_id = check_run_id(run_id)
        self.canary = canary
        self.staging = staging_root / self.step_id / self.run_id
        self.record = RunRecord(run_id=self.run_id, step_id=self.step_id, key_ids=canary.key_ids())
        self.pin_guard: PinGuard | None = None
        self._pins_source: str | None = None
        self.command_log: CommandLog | None = None
        # MF-3: requests the runner sends are registered here; the command log names them by id.
        self.request_redactor = RequestRedactor()
        self._key_dir: Path | None = None
        self.halt = SessionHalt()
        self.halt.on_halt(lambda reason, container: self.record.stop(reason))

    @classmethod
    def start(cls, step_id: str, *, staging_root: Path = STAGING_ROOT) -> ProvingSession:
        return cls(
            step_id=step_id,
            run_id=new_run_id(step_id),
            canary=CanaryEnvironment.generate(),
            staging_root=staging_root,
        )

    @classmethod
    def inside(
        cls,
        step_id: str,
        run_id: str,
        *,
        environ: Mapping[str, str] | None = None,
        staging_root: Path = STAGING_ROOT,
    ) -> ProvingSession:
        env = os.environ if environ is None else environ
        require_canary_environment(env)
        canary = CanaryEnvironment({n: env.get(n, "") for n in CANARY_CREDENTIALS})
        return cls(step_id=step_id, run_id=run_id, canary=canary, staging_root=staging_root)

    @property
    def audit_key_file(self) -> Path:
        """This session's empty, owner-only (0600) audit key file, made on first use.

        It lives in a private (0700) temporary directory, outside every data directory. Martes
        fills it in place at the engine's first use; nothing in the runner opens it.
        """
        if self._key_dir is None:
            directory = Path(tempfile.mkdtemp(prefix="martes-session-key-"))
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            os.close(os.open(directory / _KEY_FILE_NAME, flags, 0o600))
            weakref.finalize(self, shutil.rmtree, directory, ignore_errors=True)
            self._key_dir = directory
        return self._key_dir / _KEY_FILE_NAME

    def close(self) -> None:
        """Remove the session's audit key file (idempotent)."""
        directory, self._key_dir = self._key_dir, None
        if directory is not None:
            shutil.rmtree(directory, ignore_errors=True)

    def launcher(self, **options: Any) -> ComposeLauncher:
        """A launcher authorised for this session's step (``secrets_file`` needs S-20 or S-26)."""
        step_id = options.pop("step_id", self.step_id)
        if step_id != self.step_id:
            raise RunnerRefused("launcher_step_mismatch", str(step_id))
        base = options.get("base_environ")
        env = os.environ if base is None else base
        guard = options.pop("pin_guard", None)
        if guard is None:
            guard = self._guard_from(env.get(PINS_ENV))
        else:
            self._adopt(guard, "explicit")
        log = options.pop("command_log", None)
        if log is None:
            if self.command_log is None:
                self.command_log = CommandLog.from_environment(
                    env,
                    step_id=self.step_id,
                    run_id=self.run_id,
                    redactor=self.request_redactor,
                )
            log = self.command_log
        run_id = options.pop("run_id", self.run_id)
        if run_id != self.run_id:
            raise RunnerRefused("launcher_run_id_mismatch")
        key_file = options.pop("audit_key_file", None)
        return ComposeLauncher(
            self.canary,
            step_id=self.step_id,
            pin_guard=guard,
            command_log=log,
            run_id=run_id,
            audit_key_file=self.audit_key_file if key_file is None else key_file,
            timeout_listener=self.record.note_timeout,
            halt=self.halt,
            **options,
        )

    def _adopt(self, guard: PinGuard, source: str) -> None:
        if self.pin_guard is not None and self.pin_guard is not guard:
            raise RunnerRefused("pin_guard_conflict")
        if self.pin_guard is None:
            self.pin_guard = guard
            self._pins_source = source
            guard.on_breach(lambda kinds: self.record.stop("image_changed_during_run", kinds))

    def _guard_from(self, named: str | None) -> PinGuard | None:
        if not named:
            return self.pin_guard
        if self.pin_guard is not None:
            if self._pins_source != named:
                raise RunnerRefused("pin_guard_conflict")
            return self.pin_guard
        guard = PinGuard.from_environment({PINS_ENV: named})
        assert guard is not None
        self._adopt(guard, named)
        return guard

    def audit_writer(self, database: Database) -> AuditWriter:
        return AuditWriter(database, self.canary.audit_key())

    def canaries(self) -> CanarySet:
        from proving.sinks.canary import CanarySet  # noqa: PLC0415 - import cycle (D2)

        return CanarySet.for_run(self.canary)

    @contextmanager
    def scope(self) -> Iterator[str]:
        """The C-23 run scope of this run (correlation for every log line and row)."""
        with run_scope(self.run_id) as run:
            yield run

    @staticmethod
    def fixture_pass(*fixture_ids: str) -> StructuredInputPass:
        """A ``StructuredInputPass`` over the named shipped fixtures (K-47 site)."""
        manifest = package_fixture_manifest()
        return StructuredInputPass(*(manifest.load(f) for f in fixture_ids), manifest=manifest)

    def record_path(self) -> Path:
        return self.staging / "run_record.json"
