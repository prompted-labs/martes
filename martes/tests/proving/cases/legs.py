"""In-container legs: registered functions the test-runner runs for a host-side case (plan S-13).

A **leg** is the part of a live case that runs in the test-runner container: the image is the
engine image plus ``martes/tests/`` (S-10, A7), on the same ``egress`` and ``internal``
networks, with the engine's fd-filter entrypoint. A leg uses product code in process (the real
C-04 transport, C-06's daemon client, C-01's loader) and reports **JSON data only** through the
staging mount.

* ``@leg`` registers a function in a module under ``proving.cases.runner``; it takes a
  ``LegContext`` and returns a JSON-ready mapping (sync or async);
* ``python -m proving.cases <module>.<function> --step S --run-id R --out PATH [--layer P]
  [--arg K=V ...]`` (``proving.cases.__main__``) runs one.

**Authorisation inside the container.** The dispatcher runs a leg only if
``MARTES_PROVING_STEP`` equals ``--step`` (the host passes it by name) and the environment
passes the N3-6 rule (every credential a ``CANARY-`` value; ``MARTES_SECRETS_FILE`` unset).

**The report holds no secret and no request text.** Before the file is created its bytes are
checked in memory for every credential value in the environment and for every canary of the run
(the request-text canary included). A report that holds any is not written; a refusal report
naming the reason is written instead. A leg that raises writes ``error_type`` and
``reason_code`` only.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from martes.config import ConfigSources, LoadedConfig, load_config
from martes.state import DataDirectory, prepare_data_directory
from proving.cases.site import loads, with_overrides, write_layer
from proving.runner.session import ProvingSession

__all__ = ["LEG_ATTRIBUTE", "LEG_PACKAGE", "LegContext", "LegFunction", "leg"]

LEG_ATTRIBUTE: Final = "__martes_proving_leg__"
LEG_PACKAGE: Final = "proving.cases.runner"

LegResult = Mapping[str, Any]
LegFunction = Callable[["LegContext"], LegResult | Awaitable[LegResult]]


def leg[L: LegFunction](function: L) -> L:
    """Register ``function`` as a leg (only registered functions can be dispatched)."""
    setattr(function, LEG_ATTRIBUTE, True)
    return function


@dataclass
class LegContext:
    """What a leg gets: its session (canaries from the environment), args, layer, scratch."""

    session: ProvingSession
    args: Mapping[str, str]
    layer: Path | None
    scratch: Path = field(default_factory=lambda: Path(tempfile.mkdtemp(prefix="martes-leg-")))
    _layers: int = 0

    @property
    def run_id(self) -> str:
        return self.session.run_id

    def arg(self, name: str, default: str | None = None) -> str:
        value = self.args.get(name, default)
        if value is None:
            raise KeyError(name)
        return value

    def data_directory(self, name: str = "data") -> DataDirectory:
        """A fresh 0700 data directory under the leg's private scratch (``/tmp`` tmpfs)."""
        return prepare_data_directory(self.scratch / name)

    def site_layer(self, overrides: Mapping[str, Any] | None = None, *, name: str = "site") -> Path:
        """The host-written layer (``--layer``) with ``overrides``, written to the scratch.

        Each call writes a new file (``<name>-<n>.toml``), so one leg can build many layers.
        """
        if self.layer is None:
            raise KeyError("layer")
        base = loads(self.layer.read_text(encoding="utf-8"))
        doc = with_overrides(base, dict(overrides or {}))
        self._layers += 1
        return write_layer(doc, self.scratch / "layers" / f"{name}-{self._layers}.toml")

    def config(
        self,
        overrides: Mapping[str, Any] | None = None,
        *,
        environ: Mapping[str, str] | None = None,
        per_query: Mapping[str, object] | None = None,
        name: str = "site",
    ) -> LoadedConfig:
        """C-01's engine-start sequence over a test layer, on a copy of the environment.

        The copy keeps C-01's ``LOGFIRE_API_KEY`` clearing from touching the leg's own
        environment, which the leg's canary scan still needs.
        """
        env = dict(os.environ if environ is None else environ)
        path = self.site_layer(overrides, name=name)
        return load_config(
            ConfigSources(site_path=path, environ=env, per_query=dict(per_query or {}))
        )
