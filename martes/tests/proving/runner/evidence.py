"""Per-command evidence of the ``.env`` closure (find->fix L2, item 1).

A ``CommandLog`` gets one JSON line for every docker command a launcher executes or refuses.
That includes the ``image ls`` reads of the pin guard. A session launcher has one whenever its
``base_environ`` holds ``MARTES_PROVING_EVIDENCE``, which ``python -m proving.runner live``
always sets. The lines go to ``<evidence>/commands/<run_id>.jsonl`` (append-only, 0644).

Each line records:

* ``argv``, shaped by these rules, applied in order to every word:

  1. a ``python -c`` program source becomes ``<python -c source sha256:<16 hex>>``;
  2. a word holding the value of any credential variable becomes ``<redacted:NAME>``. The
     values checked are those of the child environment (canaries) and of this process's own
     environment (``CREDENTIAL_VARIABLES``), in raw, JSON-escaped and percent-encoded form. A
     value shorter than 8 characters cannot be matched safely, so every word is redacted
     (``<redacted:uncheckable>``);
  3. ``-e NAME=VALUE`` or ``--env NAME=VALUE`` keeps the name only (``NAME=<redacted>``). The
     launcher never builds that form; the rule exists so a value cannot pass through;
  4. a word of the form ``NAME_KEY=value`` (``capture.scrub.key_named_flag``, FU-M0-60) keeps the
     name and drops the value, and counts as a hit even when the value is not in the credential
     set. It applies before rule 3, and it covers the joined flag too: ``--env=NAME_KEY=value``
     and ``-e=NAME_KEY=value`` keep ``...NAME_KEY=<redacted>`` (S-62a F-05);

* ``env_names``: the sorted names of the child environment, never a value;
* ``closure``:

  * ``compose_command``;
  * ``env_file_flag_first``: argv[2] is ``--env-file``;
  * ``env_file_empty``: that file is a regular, empty file at record time;
  * ``compose_disable_env_file``: ``COMPOSE_DISABLE_ENV_FILE=1``;
  * ``secrets_file_set``;
  * ``secrets_file_authorised``: the step is S-20 or S-26;
  * ``other_compose_vars``;
  * ``run_id_variable_set`` and ``run_id_variable_matches``: ``MARTES_RUN_ID`` is present, and
    equals this log's run id (L2b; set on ``up`` only);
  * ``closure_holds``, the conjunction. For a compose command it needs the flag first and the
    file empty. For every command it needs the disable flag, no other ``COMPOSE_*`` name,
    either no secrets file or an authorised step, and a ``MARTES_RUN_ID`` that is absent or
    equal to the run id;

* ``credential_values_on_argv``: counted before redaction, and must be 0;
* ``request_words_redacted`` (MF-3): the count of argv words that held a request the runner had
  registered (``proving.runner.requests``). Each such word is shown as ``<request:MEMBER_ID>``,
  never as text. A ``triage`` or ``eval`` invocation carries its request in argv, so this is
  expected to be non-zero there and 0 everywhere else;
* ``returncode``, ``started_at``, ``ended_at``, and ``refused`` (a reason code, or null);
* ``budget_s`` and ``budget_basis``: the command's timeout and where it came from (fixL5);
  ``container``: the one-off container it starts, or null;
* ``cleanup``: null, or for a ``command_timed_out`` line the steps taken on that container
  (shaped argv and return code each, or a ``skipped``, ``found``, ``ambiguous``,
  ``unparsed_listing`` or ``id_unreadable`` marker);
* ``cleanup_ok``: null, or for a ``command_timed_out`` line whether the container is known to be
  gone. It is false when the clean-up was skipped, the listing failed or was ambiguous, or a
  ``stop`` or ``rm`` failed (fixL6, R9-5);
* ``pins_changed``: null, or for a guarded ``command_timed_out`` line the image kinds the
  after-run pin check found changed (``[]``: none; fixL6, R9-6).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from proving.runner.canary_env import CREDENTIAL_VARIABLES, SECRETS_FILE_VARIABLE
from proving.runner.errors import RunnerRefused
from proving.runner.ids import check_run_id, check_step_id
from proving.runner.requests import shape_request_words

if TYPE_CHECKING:
    from proving.runner.compose import CommandResult, ComposeInvocation
    from proving.runner.requests import RequestRedactor

__all__ = ["COMMAND_SCHEMA", "EVIDENCE_ENV", "CommandLog", "closure_of", "shape_argv"]

COMMAND_SCHEMA: Final = "martes.proving-command/1"
EVIDENCE_ENV: Final = "MARTES_PROVING_EVIDENCE"
SECRETS_STEPS: Final = frozenset({"S-20", "S-26"})
DISABLE: Final = "COMPOSE_DISABLE_ENV_FILE"
RUN_ID_VARIABLE: Final = "MARTES_RUN_ID"


def _credential_values(*environs: Mapping[str, str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for environ in environs:
        for name in CREDENTIAL_VARIABLES:
            value = environ.get(name)
            if value:
                values.setdefault(f"{name}:{value}", name)
    return values


def shape_argv(argv: Sequence[str], *environs: Mapping[str, str]) -> tuple[list[str], int]:
    """The argv under the module's three rules, and the count of credential-bearing words."""
    from capture.scrub import (  # noqa: PLC0415 - import cycle (D2)
        MIN_CHECKABLE,
        forms_of,
        key_named_flag,
    )

    keyed = _credential_values(*environs)
    checks: list[tuple[str, frozenset[bytes]]] = []
    uncheckable = False
    for key, name in keyed.items():
        value = key.split(":", 1)[1]
        if len(value.strip()) < MIN_CHECKABLE:
            uncheckable = True
        checks.append((name, forms_of(value)))
    shaped: list[str] = []
    hits = 0
    after_c = False
    after_e = False
    for word in argv:
        if after_c:
            digest = hashlib.sha256(word.encode("utf-8")).hexdigest()[:16]
            shaped.append(f"<python -c source sha256:{digest}>")
            after_c = False
            continue
        raw = word.encode("utf-8", "surrogatepass")
        named = next((name for name, forms in checks if any(f in raw for f in forms)), None)
        key_named = key_named_flag(word)
        if named is not None:
            hits += 1
            shaped.append(f"<redacted:{named}>")
        elif key_named is not None:
            # FU-M0-60: a value under a ``*_KEY`` name is redacted by its name, whether or not
            # its value is in the credential set. The name is kept, the value is not -- on its
            # own word or on a joined flag (``--env=NAME_KEY=value``; S-62a F-05).
            hits += 1
            at = word.index(f"{key_named}=")
            shaped.append(word[: at + len(key_named) + 1] + "<redacted>")
        elif uncheckable:
            shaped.append("<redacted:uncheckable>")
        elif after_e and "=" in word:
            shaped.append(word.split("=", 1)[0] + "=<redacted>")
        else:
            shaped.append(word)
        after_c = word == "-c"
        after_e = word in ("-e", "--env")
    return shaped, hits


def closure_of(
    argv: Sequence[str], env: Mapping[str, str], step_id: str, run_id: str | None = None
) -> dict[str, Any]:
    compose = len(argv) > 1 and argv[1] == "compose"
    flag_first = compose and len(argv) > 3 and argv[2] == "--env-file"
    empty: bool | None = None
    if flag_first:
        try:
            info = os.lstat(argv[3])
            empty = stat.S_ISREG(info.st_mode) and info.st_size == 0
        except OSError:
            empty = False
    disable = env.get(DISABLE) == "1"
    secrets_set = SECRETS_FILE_VARIABLE in env
    authorised = step_id in SECRETS_STEPS
    others = sorted(n for n in env if n.startswith("COMPOSE_") and n != DISABLE)
    run_set = RUN_ID_VARIABLE in env
    run_matches = run_set and env[RUN_ID_VARIABLE] == run_id
    holds = (
        (not compose or (flag_first and empty is True))
        and disable
        and not others
        and (not secrets_set or authorised)
        and (not run_set or run_matches)
    )
    return {
        "compose_command": compose,
        "env_file_flag_first": flag_first,
        "env_file_empty": empty,
        "compose_disable_env_file": disable,
        "secrets_file_set": secrets_set,
        "secrets_file_authorised": authorised,
        "other_compose_vars": others,
        "run_id_variable_set": run_set,
        "run_id_variable_matches": run_matches,
        "closure_holds": holds,
    }


class CommandLog:
    """Append-only JSON lines, one per docker command, under ``<directory>/commands/``."""

    def __init__(
        self,
        directory: Path,
        *,
        step_id: str,
        run_id: str,
        redactor: RequestRedactor | None = None,
    ) -> None:
        if not directory.is_absolute():
            raise RunnerRefused("evidence_directory_not_absolute")
        self.step_id = check_step_id(step_id)
        self.run_id = check_run_id(run_id)
        self.path = directory / "commands" / f"{self.run_id}.jsonl"
        # MF-3: request words the runner registered are named by member id, never shown.
        self.redactor = redactor

    @classmethod
    def from_environment(
        cls,
        environ: Mapping[str, str],
        *,
        step_id: str,
        run_id: str,
        redactor: RequestRedactor | None = None,
    ) -> CommandLog | None:
        named = environ.get(EVIDENCE_ENV)
        if not named:
            return None
        return cls(Path(named), step_id=step_id, run_id=run_id, redactor=redactor)

    def _shape(
        self, argv: Sequence[str], invocation: ComposeInvocation
    ) -> tuple[list[str], int, int]:
        """The argv under the credential rules, then the request rule (MF-3), and both counts."""
        shaped, hits = shape_argv(argv, invocation.env, os.environ)
        shaped, requests = shape_request_words(shaped, self.redactor)
        return shaped, hits, requests

    def entry(
        self,
        invocation: ComposeInvocation,
        result: CommandResult | None,
        refused: str | None,
    ) -> dict[str, Any]:
        argv, hits, requests = self._shape(invocation.argv, invocation)
        return {
            "schema": COMMAND_SCHEMA,
            "step_id": self.step_id,
            "run_id": self.run_id,
            "argv": argv,
            "env_names": sorted(invocation.env),
            "closure": closure_of(invocation.argv, invocation.env, self.step_id, self.run_id),
            "credential_values_on_argv": hits,
            "request_words_redacted": requests,
            "guarded": invocation.guarded,
            "budget_s": invocation.timeout,
            "budget_basis": invocation.budget_basis,
            "container": invocation.container,
            "cleanup": None,
            "cleanup_ok": None,
            "pins_changed": None,
            "stdin_bytes": None,
            "returncode": None if result is None else result.returncode,
            "started_at": None if result is None else result.started_at,
            "ended_at": time.time() if result is None else result.ended_at,
            "refused": refused,
        }

    def record(
        self,
        invocation: ComposeInvocation,
        result: CommandResult | None,
        refused: str | None = None,
        *,
        stdin_bytes: int | None = None,
        cleanup: list[dict[str, object]] | None = None,
        cleanup_ok: bool | None = None,
        pins_changed: list[str] | None = None,
    ) -> None:
        entry = self.entry(invocation, result, refused)
        entry["stdin_bytes"] = stdin_bytes
        entry["cleanup_ok"] = cleanup_ok
        entry["pins_changed"] = None if pins_changed is None else sorted(pins_changed)
        if cleanup is not None:
            entry["cleanup"] = [
                {**step, "argv": self._shape(step["argv"], invocation)[0]}  # type: ignore[arg-type]
                if "argv" in step
                else dict(step)
                for step in cleanup
            ]
        line = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o644)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
