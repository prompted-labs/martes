"""The proving run record (plan S-12b; G1 card "Recorded"; CP-D1 items 10 and 11).

"Recorded" means written to a run artifact with the run id, the UTC date and the version or
model string observed. ``RunRecord`` holds exactly that, plus what each pinned criterion needs:

* ``run_id`` (C-23 form, ``[0-9a-z]{1,64}``), ``step_id``, the UTC start date and times;
* the versions of the installed distributions and the interpreter (``record_versions``);
* the model strings and digests observed (``record_model``);
* the image ids each result ran on (``record_image``), checked against the S-14p pin;
* the key ids of the ephemeral keys, never the keys (A10; C3);
* the recorded observations and results;
* every command timeout of the session (``timeouts``, from ``CommandTimeout.summary``), and
  ``cleanup_ok``: false once a timed-out one-off container may still exist (fixL6, R9-5).

**Evidence validity (CP-D1 item 10).** ``add_result`` requires the image kind it ran on to have
been recorded. A result on an image whose observed id differs from the S-14p pin is kept but
marked ``credited: false`` with ``superseded_digest``: it does not count toward the DoD.

**Nothing secret.** Values are JSON scalars, lists and objects only, and ``write`` checks the
serialised bytes in memory for every credential value present in the environment before the
file is created (the same check as recording promotion, C5); a hit refuses the write.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from proving.runner.errors import RunnerRefused
from proving.runner.ids import check_run_id, check_step_id

__all__ = ["RUN_RECORD_SCHEMA", "VERSION_DISTRIBUTIONS", "RunRecord"]

RUN_RECORD_SCHEMA: Final = "martes.proving-run/1"
VERSION_DISTRIBUTIONS: Final = (
    "martes",
    "pydantic-ai-slim",
    "pydantic-ai-harness",
    "pydantic",
    "openai",
    "httpx2",
    "logfire",
    "logfire-sdk",
    "opentelemetry-sdk",
    "qdrant-client",
    "pyoxigraph",
)
_IMAGE_ID: Final = re.compile(r"sha256:[0-9a-f]{64}", re.ASCII)
_DIGEST: Final = re.compile(r"(sha256:)?[0-9a-f]{64}", re.ASCII)
_NAME: Final = re.compile(r"[a-z][a-z0-9]*([_.-][a-z0-9]+)*", re.ASCII)
_MAX_TEXT: Final = 1024


def _now() -> datetime:
    return datetime.now(UTC)


def _iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _check_json(value: Any, where: str) -> Any:
    """Copy ``value`` if it is plain JSON data with short single-line strings; refuse otherwise."""
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise RunnerRefused("record_value_not_finite", where)
        return value
    if isinstance(value, str):
        if type(value) is not str or len(value) > _MAX_TEXT or "\n" in value or "\r" in value:
            raise RunnerRefused("record_value_refused", where)
        return value
    if isinstance(value, list | tuple):
        return [_check_json(v, where) for v in value]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or _NAME.fullmatch(key) is None:
                raise RunnerRefused("record_key_refused", where)
            out[key] = _check_json(item, f"{where}.{key}")
        return out
    raise RunnerRefused("record_value_refused", where)


class RunRecord:
    """One proving run's record. Build it at run start; ``write`` it once at the end."""

    def __init__(
        self,
        *,
        run_id: str,
        step_id: str,
        key_ids: Mapping[str, str],
        started_at: datetime | None = None,
    ) -> None:
        check_run_id(run_id)
        check_step_id(step_id)
        for name, key_id in key_ids.items():
            if re.fullmatch(r"[0-9a-f]{16}", key_id) is None:
                raise RunnerRefused("key_id_invalid", name)
        self.run_id = run_id
        self.step_id = step_id
        start = started_at if started_at is not None else _now()
        self._started = start.astimezone(UTC)
        self._finished: datetime | None = None
        self._key_ids = dict(key_ids)
        self._versions: dict[str, str | None] = {}
        self._models: dict[str, dict[str, Any]] = {}
        self._images: dict[str, dict[str, Any]] = {}
        self._observations: dict[str, Any] = {}
        self._results: list[dict[str, Any]] = []
        self._stopped: dict[str, Any] | None = None
        self._timeouts: list[dict[str, Any]] = []
        self._written = False

    # ------------------------------------------------------------------ what was observed

    def record_versions(self) -> dict[str, str | None]:
        """Installed versions (``None``: not installed), the interpreter and the platform."""
        for dist in VERSION_DISTRIBUTIONS:
            try:
                self._versions[dist] = importlib.metadata.version(dist)
            except importlib.metadata.PackageNotFoundError:
                self._versions[dist] = None
        self._versions["python"] = platform.python_version()
        self._versions["platform"] = f"{platform.system().lower()}-{platform.machine().lower()}"
        return dict(self._versions)

    def record_model(self, role: str, *, tag: str, digest: str | None, **fields: Any) -> None:
        """The model string and digest a role used (and any further observed fields)."""
        if _NAME.fullmatch(role) is None or not isinstance(tag, str) or not tag:
            raise RunnerRefused("model_record_invalid", role)
        if digest is not None and _DIGEST.fullmatch(digest) is None:
            raise RunnerRefused("model_digest_invalid", role)
        entry = {"tag": tag, "digest": digest, **fields}
        self._models[role] = _check_json(entry, f"models.{role}")

    def record_image(self, kind: str, *, reference: str, observed: str, pinned: str) -> bool:
        """The image id a kind ran on, against its S-14p pin; returns whether they match."""
        if kind not in ("engine", "test_runner", "otlp_receiver"):
            raise RunnerRefused("image_kind_unknown", kind)
        if _IMAGE_ID.fullmatch(observed) is None or _IMAGE_ID.fullmatch(pinned) is None:
            raise RunnerRefused("image_id_invalid", kind)
        self._images[kind] = {
            "reference": _check_json(reference, f"images.{kind}"),
            "observed": observed,
            "pinned": pinned,
            "matches_pin": observed == pinned,
        }
        return observed == pinned

    def observe(self, name: str, value: Any) -> None:
        """Record one named observation (JSON data only; recorded once)."""
        if _NAME.fullmatch(name) is None:
            raise RunnerRefused("observation_name_invalid")
        if name in self._observations:
            raise RunnerRefused("observation_already_recorded", name)
        self._observations[name] = _check_json(value, name)

    def add_result(self, name: str, *, image: str, data: Mapping[str, Any]) -> bool:
        """Add one live result, bound to the image kind it ran on; returns whether it counts."""
        if _NAME.fullmatch(name) is None:
            raise RunnerRefused("result_name_invalid")
        recorded = self._images.get(image)
        if recorded is None:
            raise RunnerRefused("image_digest_unrecorded", image)
        credited = bool(recorded["matches_pin"]) and self._stopped is None
        if self._stopped is not None:
            reason: str | None = str(self._stopped["reason"])
        else:
            reason = None if credited else "superseded_digest"
        self._results.append(
            {
                "name": name,
                "image": image,
                "image_id": recorded["observed"],
                "credited": credited,
                "reason": reason,
                "data": _check_json(dict(data), f"results.{name}"),
            }
        )
        return credited

    def stop(self, reason: str, kinds: Sequence[str] = ()) -> None:
        """Stop the run (D4: an image id changed during it). Every result, recorded already
        or later, is ``credited: false`` with ``reason``."""
        if _NAME.fullmatch(reason) is None:
            raise RunnerRefused("stop_reason_invalid")
        if self._stopped is None:
            self._stopped = {"reason": reason, "image_kinds": sorted(kinds), "at": _iso(_now())}
        for result in self._results:
            result["credited"] = False
            result["reason"] = reason

    @property
    def stopped(self) -> bool:
        return self._stopped is not None

    def note_timeout(self, summary: Mapping[str, Any]) -> None:
        """Record one command timeout (``CommandTimeout.summary``; fixL6, R9-5). The record's
        ``cleanup_ok`` is false once any timed-out container may still exist."""
        entry = _check_json(dict(summary), "timeouts")
        if not isinstance(entry.get("cleanup_ok"), bool):
            raise RunnerRefused("timeout_summary_invalid", "cleanup_ok")
        self._timeouts.append(entry)

    @property
    def cleanup_ok(self) -> bool:
        return all(entry["cleanup_ok"] for entry in self._timeouts)

    # ------------------------------------------------------------------ output

    def finish(self, finished_at: datetime | None = None) -> None:
        self._finished = (finished_at if finished_at is not None else _now()).astimezone(UTC)

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": RUN_RECORD_SCHEMA,
            "run_id": self.run_id,
            "step_id": self.step_id,
            "date_utc": self._started.date().isoformat(),
            "started_at": _iso(self._started),
            "finished_at": None if self._finished is None else _iso(self._finished),
            "versions": dict(self._versions),
            "models": dict(self._models),
            "images": dict(self._images),
            "key_ids": dict(self._key_ids),
            "observations": dict(self._observations),
            "results": list(self._results),
            "stopped": None if self._stopped is None else dict(self._stopped),
            "timeouts": [dict(entry) for entry in self._timeouts],
            "cleanup_ok": self.cleanup_ok,
        }

    def serialise(self) -> bytes:
        return (json.dumps(self.as_dict(), sort_keys=True, indent=2) + "\n").encode("utf-8")

    def write(self, path: Path, *, environ: Mapping[str, str] | None = None) -> Path:
        """Write the record once, after the in-memory credential check; never overwrite."""
        if self._written:
            raise RunnerRefused("record_already_written")
        data = self.serialise()
        from capture.scrub import credential_hits  # noqa: PLC0415 - import cycle (D2)

        hits = credential_hits(data, os.environ if environ is None else environ)
        if hits:
            raise RunnerRefused("record_holds_credential", hits[0])
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        self._written = True
        return path
