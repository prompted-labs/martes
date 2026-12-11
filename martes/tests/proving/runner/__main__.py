"""``python -m proving.runner``: the sanctioned entries of the proving runner.

Run every verb from ``martes/tests``, so that ``proving``, ``capture`` and ``scans`` import::

    cd martes/tests && PYTHONPATH=../src uv run python -m proving.runner <verb> ...

**The verbs.**

* ``build --step S-14p --pin N --pins-out PATH [--previous PATH] [--only KIND]... [--no-cache]
  [--pull]`` -- builds (or carries forward) the three images as pin N.
  It is the only place the ``:m0`` tags may be built. A build anywhere else, a deploy-side
  proving build included, moves a tag off its pin and every guarded command refuses until the
  next re-pin.
* ``live --step S-nn --pins PATH --evidence DIR [--site PATH] [--case ID]...`` -- runs the
  step's live cases.
* ``preflight --pins PATH`` -- starts every container-side program in its pinned image, with no
  network.

**The closure, for every verb.** Each docker command gets an allowlisted, canary-only child
environment. It never holds ``MARTES_SECRETS_FILE`` or a caller's ``COMPOSE_*``, and it sets
``COMPOSE_DISABLE_ENV_FILE=1``. Compose commands carry ``--env-file <empty file>``.
``martes/deploy/.env`` is never opened. Every record holds argv and names, never an
environment value.

``build`` (S-14p; S28-05; D4; L4)
    Builds pin ``N`` from ``martes/``. ``--previous`` names pin N-1's file (v1 or v2).

    1. **Keep the previous pin.** Each previous image still on the host is read
       (``docker image inspect --format {{json .}} <id>``). It must have its recorded id and,
       for a v2 file, its recorded ``content/1`` digest; otherwise the build refuses with
       ``previous_pin_*_mismatch``. It is then tagged ``<repo>:pin-<N-1>``, so it is never
       garbage-collected while results depend on it. Nothing is ever deleted. A previous image
       that is gone is listed in ``previous_absent``.
    2. **Each kind, in order: engine, test-runner, otlp-receiver.**

       * **Built** (the default, and every kind ``--only`` names). This is ``docker build``
         with ``--provenance=false --sbom=false``. The installed buildx (v0.36.1) documents
         ``--provenance`` as "Shorthand for --attest=type=provenance" and ``--sbom`` as
         "Shorthand for --attest=type=sbom". With attestations on, each build adds a
         per-build attestation manifest to the image index, so a fully cached rebuild gets a
         new image id. This host uses the containerd image store
         (``driver-type io.containerd.snapshotter.v1``), where the image id is that index
         digest.

         The test-runner is built from the engine through the named context
         ``engine_image=docker-image://martes-engine:m0``. The engine tag is checked against
         the pinned engine id right before and right after.

         If the new image's ``content/1`` equals the previous pin's (same layers, same
         config: entrypoint, user, env, workdir, and so on), the new image is tagged
         ``<repo>:pin-<N>-rebuilt`` and ``:m0`` is moved back to the previous image id
         (``source: restored``). Unchanged inputs keep their pinned identity, and earlier
         results stay valid on that kind.
       * **Carried** (a kind ``--only`` does not name). It is not built. Its ``:m0`` tag must
         still hold the previous id and the previous content, or the build refuses with
         ``carry_forward_mismatch``.

    3. **Pin.** Each pinned image is tagged ``<repo>:pin-<N>``. Every ``:m0`` and
       ``:pin-<N>`` tag is read back, and each must hold its pinned id and content.

    Two files are written once, never overwritten: ``--pins-out`` (``martes.proving-pins/2``:
    flat ids plus ``identity_form``, ``pin`` and per-kind ``images``) and
    ``<pins-out stem>.images.txt``. The images file lists each kind's ``content_first_pin``,
    which lets a reader show that result R, recorded on image id X, ran on content identical
    to pin N.

    The guard still compares image ids. An image id covers its config digest and every layer,
    so any content change is still caught before and after every run.

    The record on stdout is ``martes.proving-build/3``: every argv and return code, plus the
    images. Docker's own output goes to stderr. A failed or drifting build writes no pins.

``live`` (S-15 to S-26)
    Runs the catalog cases of ``--step`` (all of them, or each ``--case``) as
    ``python -m pytest <nodes> -m live -p no:cacheprovider --tb=short -rA
    --junitxml=<evidence>/junit-<step>.xml``, from ``martes/``. pytest runs in a new
    environment holding only:

    * the allowlisted host variables (``PATH``, ``HOME``, ``DOCKER_*``, and so on);
    * ``MARTES_PROVING_STEP=<step>`` (the authorised step);
    * ``MARTES_PROVING_PINS=<pins>``;
    * ``MARTES_SITE_CONFIG=<site>``, only when ``--site`` is given. Without it the cases
      generate their own base layer;
    * ``MARTES_PROVING_EVIDENCE=<evidence>``;
    * ``PYTHONPATH=<martes>/src:<martes>/tests``;
    * the operator passthrough (``proving.runner.live_env``; fixL8):
      ``MARTES_PROVING_DEEPSEEK_METHOD`` when ``PT-1.a`` is selected and
      ``MARTES_PROVING_RECORDS`` when ``PT-8`` is, each only when set in the operator's
      environment and only after its value check (a bad value refuses the run,
      ``live_passthrough_invalid``). Nothing else from the operator's environment is passed.

    No credential variable is passed; the cases generate ``CANARY-`` values per run. For S-20
    and S-26 the cases use the secrets file at its documented path,
    ``martes/deploy/.env``. They pass it as a path only (``ComposeLauncher(secrets_file=)``),
    and only for those two steps.

    Before pytest starts, the local tags must equal the pins. Every Compose ``run`` and ``up``
    is then pin-checked before and after (``PinGuard``). A change stops the session and marks
    its run record not credited. Every docker command of the cases, and of the entry's own pin
    check, is recorded under ``<evidence>/commands/<run_id>.jsonl``
    (``proving.runner.evidence``): shaped argv, environment names and closure booleans. The
    entry writes ``live-<step>-<UTC>.json`` to the evidence directory (argv, environment names,
    cases, the pin-check log, exit status) and exits with pytest's status.
    Example::

        cd martes/tests && PYTHONPATH=../src uv run python -m proving.runner live \\
            --step S-15 --pins <RH>/proving/image_pins.json \\
            --evidence <RH>/proving/PT-0/evidence

``preflight``
    For each program, ``docker run --rm --pull never --network none`` of its pinned image id,
    with the compose hardening. The programs are:

    * every engine-side program (``proving/cases/engine/prog_*.py`` and
      ``proving/runner/engine/prog_*.py``), as ``python -c <source> --preflight`` on the
      engine pin;
    * every test-runner leg module, on the test-runner pin, through the harness's own
      ``LEG_BOOTSTRAP`` exactly as a real leg starts: ``python -c <LEG_BOOTSTRAP> --preflight
      <module>`` in the image's working directory, ``/opt/martes`` (V14-18);
    * the sinks library, ``python -m proving.sinks --preflight`` in ``/opt/martes/tests``.

    The preflight contract: on ``--preflight`` a program imports everything, constructs its
    loggers and validates every record it would write. It makes no network call and no daemon
    contact. It prints exactly one ``martes.result/1`` line, command ``preflight``, with
    fields ``program`` (its own name) and ``ok: true``, and exits 0. One
    ``martes.proving-preflight/1`` line per program goes to stdout. Container output is
    counted, never printed. The exit status is 0 only when every program passed.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from proving.runner.compose import (
    BUILD_ORDER,
    INHERITED_VARIABLES,
    MARTES_ROOT,
    CommandResult,
    CommandRunner,
    ComposeInvocation,
    ComposeLauncher,
    subprocess_runner,
)
from proving.runner.errors import RunnerRefused
from proving.runner.evidence import CommandLog
from proving.runner.ids import check_step_id
from proving.runner.live_env import live_passthrough
from proving.runner.pins import (
    IDENTITY_FORM,
    IMAGE_REFERENCES,
    MAX_PIN,
    PINS_ENV,
    ImageContent,
    PinDocument,
    PinnedImage,
    load_pin_document,
    load_pins,
    pin_tag,
    same_content,
    write_pin_document,
)
from proving.runner.results import parse_cli_output
from proving.runner.session import ProvingSession
from scans.code.product_scans import is_sensitive_name

BUILD_SCHEMA: Final = "martes.proving-build/3"
LIVE_SCHEMA: Final = "martes.proving-live/1"
PREFLIGHT_SCHEMA: Final = "martes.proving-preflight/1"
BUILD_STEP: Final = "S-14p"
LIVE_STEP_ENV: Final = "MARTES_PROVING_STEP"
EVIDENCE_ENV: Final = "MARTES_PROVING_EVIDENCE"
SITE_ENV: Final = "MARTES_SITE_CONFIG"
TESTS_ROOT: Final = MARTES_ROOT / "tests"
ENGINE_PROGRAM_DIRS: Final = (
    TESTS_ROOT / "proving" / "cases" / "engine",
    TESTS_ROOT / "proving" / "runner" / "engine",
)
LEG_MODULES_DIR: Final = TESTS_ROOT / "proving" / "cases" / "runner"
CONTAINER_WORKDIR: Final = "/opt/martes"

PytestRunner = Callable[[Sequence[str], Mapping[str, str], Path], int]


def _pytest_runner(argv: Sequence[str], env: Mapping[str, str], cwd: Path) -> int:
    """Run pytest with exactly ``env``, no shell, output to this terminal."""
    return subprocess.run(  # noqa: S603 - fixed argv built here, no shell
        list(argv), env=dict(env), cwd=cwd, stdin=subprocess.DEVNULL, check=False
    ).returncode


def _absolute(path: Path, what: str) -> Path:
    if not path.is_absolute() or any(c in str(path) for c in "\n\r\x00"):
        raise RunnerRefused("path_not_absolute", what)
    return path


# ---------------------------------------------------------------------- build


def _images_path(pins_out: Path) -> Path:
    return pins_out.with_name(pins_out.stem + ".images.txt")


def _images_text(document: PinDocument, previous: PinDocument | None) -> str:
    """The images.txt-style record of one pin: one line per kind, values never included."""
    lines = [
        f"# martes image pin {document.pin} ({document.identity_form})",
        "# kind | image_id | content | content_first_pin | source | pin_tag | summary",
    ]
    for kind, image in sorted(document.images.items()):
        lines.append(
            " | ".join(
                [
                    kind,
                    image.image_id,
                    image.content,
                    str(image.content_first_pin),
                    image.source,
                    image.pin_tag,
                    json.dumps(dict(image.summary), sort_keys=True),
                ]
            )
        )
    if previous is not None:
        same = same_content(previous, document)
        lines.append(
            "# same content as the previous pin: "
            + ", ".join(f"{kind}={same[kind]}" for kind in sorted(same) if kind in document.ids)
        )
    lines.append(
        "# A result recorded on image id X (kind K) ran on content identical to every pin from"
        " K's content_first_pin to this one."
    )
    return "\n".join(lines) + "\n"


def _write_new(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def build(
    step_id: str,
    pins_out: Path,
    *,
    pin: int,
    previous: Path | None = None,
    only: Sequence[str] = (),
    no_cache: bool = False,
    pull: bool = False,
    runner: CommandRunner = subprocess_runner,
    base_environ: Mapping[str, str] | None = None,
) -> tuple[dict[str, object], bytes]:
    """Build (or carry forward) engine, test-runner (from that engine) and otlp-receiver as pin
    ``pin``; give each image whose content equals the previous pin's its previous image id;
    tag every pinned image ``:pin-<pin>``; write the v2 pins file and its images record.
    Returns the record and Docker's combined output. See the module docstring."""
    if check_step_id(step_id) != BUILD_STEP:
        raise RunnerRefused("build_step_refused", step_id)
    if type(pin) is not int or not 1 <= pin <= MAX_PIN:
        raise RunnerRefused("pin_number_invalid")
    _absolute(pins_out, "pins_out")
    images_out = _images_path(pins_out)
    for path in (pins_out, images_out):
        if path.exists() or path.is_symlink():
            raise RunnerRefused("pins_file_exists")
    chosen = tuple(dict.fromkeys(only))
    if any(kind not in BUILD_ORDER for kind in chosen):
        raise RunnerRefused("build_kind_unknown")
    before: PinDocument | None = None
    if previous is not None:
        before = load_pin_document(_absolute(previous, "previous"))
    if chosen and before is None:
        raise RunnerRefused("only_needs_previous")
    before_pin: int | None = None
    if before is not None:
        before_pin = before.pin if before.pin is not None else pin - 1
        if not 1 <= before_pin < pin:
            raise RunnerRefused("pin_not_after_previous")
    session = ProvingSession.start(step_id)
    record: dict[str, object] = {
        "schema": BUILD_SCHEMA,
        "step_id": session.step_id,
        "pin": pin,
        "previous": None if previous is None else str(previous),
        "previous_pin": before_pin,
        "only": list(chosen),
    }
    commands: list[list[str]] = []
    codes: list[int] = []
    absent: list[str] = []
    output = bytearray()
    record.update(commands=commands, returncodes=codes, previous_absent=absent, pins=None)
    launcher = ComposeLauncher(
        session.canary, runner=runner, base_environ=base_environ, step_id=session.step_id
    )

    def run(invocation: ComposeInvocation, refusal: str) -> CommandResult:
        result = launcher.execute(invocation)
        commands.append(list(invocation.argv))
        codes.append(result.returncode)
        output.extend(result.stdout + result.stderr)
        if result.returncode != 0 and refusal:
            raise RunnerRefused(refusal)
        return result

    images: dict[str, PinnedImage] = {}
    with launcher:
        # 1. Keep the previous pin's images: check each is unchanged, tag it :pin-<previous>.
        kept: dict[str, ImageContent] = {}
        for kind, old_id in sorted(before.ids.items()) if before is not None else ():
            if before is None or before_pin is None:  # pragma: no cover - narrowed above
                raise RunnerRefused("previous_pin_unreadable")
            found = launcher.image_content(old_id)
            if found is None:
                absent.append(kind)
                continue
            ident, content = found
            if ident != old_id:
                raise RunnerRefused("previous_pin_id_mismatch", kind)
            if kind in before.images and before.images[kind].content != content.digest:
                raise RunnerRefused("previous_pin_content_mismatch", kind)
            run(launcher.tag_command(old_id, pin_tag(kind, before_pin)), "tag_failed")
            kept[kind] = content

        def first_pin(kind: str) -> int:
            if before is None or before_pin is None:  # pragma: no cover - kept implies before
                raise RunnerRefused("previous_pin_unreadable")
            if kind in before.images:
                return before.images[kind].content_first_pin
            return before_pin

        # 2. Each kind in order: carried forward (--only names others), or built.
        for kind in BUILD_ORDER:
            reference = IMAGE_REFERENCES[kind]
            if chosen and kind not in chosen:
                if before is None:  # pragma: no cover - --only needs --previous
                    raise RunnerRefused("only_needs_previous")
                if kind not in before.ids:
                    # Q-17: a kind absent from a pre-M3 pins file is carried forward, not fatal,
                    # for the kinds an M2 pins file predates. The allowance cannot start an
                    # unpinned image: a kind with no pin is still refused at use by
                    # `image_pin_missing` (compose.py), so `--only engine` against an M2 file
                    # works while nothing unpinned ever runs.
                    if kind in ("otlp_receiver", "parser", "qdrant"):
                        continue
                    raise RunnerRefused("carry_forward_missing", kind)
                current = launcher.image_content(reference)
                if (
                    kind not in kept
                    or current is None
                    or current[0] != before.ids[kind]
                    or current[1].digest != kept[kind].digest
                ):
                    raise RunnerRefused("carry_forward_mismatch", kind)
                images[kind] = PinnedImage(
                    before.ids[kind],
                    kept[kind].digest,
                    first_pin(kind),
                    pin_tag(kind, pin),
                    "carried",
                    kept[kind].summary,
                )
                continue
            if kind == "test_runner" and (
                launcher.image_id(IMAGE_REFERENCES["engine"]) != images["engine"].image_id
            ):
                raise RunnerRefused("engine_changed_during_build", "before_test_runner")
            result = run(launcher.docker_build(kind, no_cache=no_cache, pull=pull), "")
            if result.returncode != 0:
                record["failed"] = kind
                return record, bytes(output)
            found = launcher.image_content(reference)
            if found is None:
                raise RunnerRefused("image_absent_after_build", kind)
            new_id, content = found
            if launcher.image_id(reference) != new_id:
                raise RunnerRefused("image_changed_during_build", kind)
            if before is not None and kind in kept and content.digest == kept[kind].digest:
                old_id = before.ids[kind]
                source = "built"
                if new_id != old_id:
                    tail = f":pin-{pin}-rebuilt"
                    run(
                        launcher.tag_command(new_id, reference.rsplit(":", 1)[0] + tail),
                        "tag_failed",
                    )
                    run(launcher.tag_command(old_id, reference), "tag_failed")
                    if launcher.image_id(reference) != old_id:
                        raise RunnerRefused("restore_failed", kind)
                    source = "restored"
                images[kind] = PinnedImage(
                    old_id,
                    content.digest,
                    first_pin(kind),
                    pin_tag(kind, pin),
                    source,
                    content.summary,
                )
            else:
                images[kind] = PinnedImage(
                    new_id, content.digest, pin, pin_tag(kind, pin), "built", content.summary
                )
            if kind == "test_runner" and (
                launcher.image_id(IMAGE_REFERENCES["engine"]) != images["engine"].image_id
            ):
                raise RunnerRefused("engine_changed_during_build", "after_test_runner")
        # 3. Tag every pinned image :pin-<pin>, then read every tag back.
        for image in images.values():
            run(launcher.tag_command(image.image_id, image.pin_tag), "tag_failed")
        for kind, image in images.items():
            if launcher.image_id(IMAGE_REFERENCES[kind]) != image.image_id:
                raise RunnerRefused("image_changed_during_build", kind)
            found = launcher.image_content(image.pin_tag)
            if found is None or found[0] != image.image_id or found[1].digest != image.content:
                raise RunnerRefused("pin_tag_mismatch", kind)
    ids = {kind: image.image_id for kind, image in images.items()}
    document = PinDocument(ids, IDENTITY_FORM, pin, images)
    write_pin_document(pins_out, document)
    _write_new(images_out, _images_text(document, before))
    record["pins"] = ids
    record["images"] = {kind: image.as_data() for kind, image in sorted(images.items())}
    record["pins_path"] = str(pins_out)
    record["images_path"] = str(images_out)
    return record, bytes(output)


# ---------------------------------------------------------------------- live


@dataclass(frozen=True)
class LivePlan:
    step_id: str
    cases: tuple[str, ...]
    argv: tuple[str, ...]
    env: Mapping[str, str]
    cwd: Path
    evidence: Path


def plan_live(
    step_id: str,
    *,
    pins: Path,
    site: Path | None = None,
    evidence: Path,
    cases: Sequence[str] = (),
    environ: Mapping[str, str] | None = None,
    python: str = sys.executable,
) -> LivePlan:
    """The pytest command and its whole environment for one step's live cases."""
    from proving.cases.catalog import cases_for_step  # noqa: PLC0415 - cases are optional here

    step = check_step_id(step_id)
    _absolute(pins, "pins")
    if site is not None:
        _absolute(site, "site")
    _absolute(evidence, "evidence")
    if (site is not None and is_sensitive_name(site.name)) or is_sensitive_name(pins.name):
        raise RunnerRefused("live_input_name_refused")
    load_pins(pins)
    specs = cases_for_step(step)
    if not specs:
        raise RunnerRefused("no_cases_for_step", step)
    if cases:
        known = {spec.case_id: spec for spec in specs}
        unknown = [c for c in cases if c not in known]
        if unknown:
            raise RunnerRefused("case_not_in_step", unknown[0])
        specs = tuple(known[c] for c in dict.fromkeys(cases))
    nodes = list(dict.fromkeys(spec.test for spec in specs))
    base = os.environ if environ is None else environ
    env = {name: base[name] for name in INHERITED_VARIABLES if name in base}
    env.update(live_passthrough(base, [spec.case_id for spec in specs]))
    env.update(
        {
            LIVE_STEP_ENV: step,
            PINS_ENV: str(pins),
            EVIDENCE_ENV: str(evidence),
            "PYTHONPATH": f"{MARTES_ROOT / 'src'}:{TESTS_ROOT}",
        }
    )
    if site is not None:
        env[SITE_ENV] = str(site)
    argv = (
        python,
        "-m",
        "pytest",
        *nodes,
        "-m",
        "live",
        "-p",
        "no:cacheprovider",
        "--tb=short",
        "-rA",
        f"--junitxml={evidence / f'junit-{step}.xml'}",
    )
    return LivePlan(step, tuple(s.case_id for s in specs), argv, env, MARTES_ROOT, evidence)


def live(
    plan: LivePlan,
    *,
    runner: CommandRunner = subprocess_runner,
    pytest_runner: PytestRunner = _pytest_runner,
) -> tuple[int, Path]:
    """Check the local tags against the pins, run pytest, write the session record."""
    pins = load_pins(Path(plan.env[PINS_ENV]))
    session = ProvingSession.start(plan.step_id)
    plan.evidence.mkdir(parents=True, exist_ok=True)
    log = CommandLog(plan.evidence, step_id=session.step_id, run_id=session.run_id)
    launcher = ComposeLauncher(
        session.canary,
        runner=runner,
        base_environ=plan.env,
        step_id=session.step_id,
        command_log=log,
    )
    with launcher:
        observed = launcher.observed_pins(sorted(pins))
    mismatched = sorted(kind for kind in pins if observed[kind] != pins[kind])
    if mismatched:
        raise RunnerRefused("image_pin_mismatch", ",".join(mismatched))
    plan.evidence.mkdir(parents=True, exist_ok=True)
    started = datetime.now(UTC)
    returncode = pytest_runner(plan.argv, plan.env, plan.cwd)
    ended = datetime.now(UTC)
    record = {
        "schema": LIVE_SCHEMA,
        "step_id": plan.step_id,
        "cases": list(plan.cases),
        "argv": list(plan.argv),
        "cwd": str(plan.cwd),
        "env_names": sorted(plan.env),
        "pins": pins,
        "pin_check_log": str(log.path),
        "returncode": returncode,
        "started_at": started.isoformat().replace("+00:00", "Z"),
        "ended_at": ended.isoformat().replace("+00:00", "Z"),
    }
    stamp = started.strftime("%Y%m%dT%H%M%S%fZ")
    path = plan.evidence / f"live-{plan.step_id}-{stamp}.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True, indent=2) + "\n")
    return returncode, path


# ---------------------------------------------------------------------- preflight


@dataclass(frozen=True)
class PreflightProgram:
    name: str
    image: str
    command: tuple[str, ...]
    workdir: str | None


def preflight_programs() -> list[PreflightProgram]:
    """Every container-side program, with the command that starts its preflight."""
    programs: list[PreflightProgram] = []
    for directory in ENGINE_PROGRAM_DIRS:
        for path in sorted(directory.glob("prog_*.py")):
            source = path.read_text(encoding="utf-8")
            programs.append(
                PreflightProgram(path.stem, "engine", ("python", "-c", source, "--preflight"), None)
            )
    programs.append(
        PreflightProgram(
            "proving.sinks",
            "test_runner",
            ("python", "-m", "proving.sinks", "--preflight"),
            CONTAINER_WORKDIR + "/tests",
        )
    )
    from proving.runner.receiver import probe_source, qdrant_probe_source  # noqa: PLC0415

    programs.append(
        PreflightProgram(
            "prog_receiver_ready",
            "test_runner",
            ("python", "-c", probe_source(), "--preflight"),
            None,
        )
    )
    programs.append(
        PreflightProgram(
            "prog_qdrant_ready",
            "test_runner",
            ("python", "-c", qdrant_probe_source(), "--preflight"),
            None,
        )
    )
    from proving.cases.harness import LEG_BOOTSTRAP  # noqa: PLC0415 - the harness's own form

    for path in sorted(LEG_MODULES_DIR.glob("legs_*.py")):
        module = f"proving.cases.runner.{path.stem}"
        programs.append(
            PreflightProgram(
                module,
                "test_runner",
                ("python", "-c", LEG_BOOTSTRAP, "--preflight", module),
                None,
            )
        )
    return programs


def judge_preflight(program: PreflightProgram, result: CommandResult) -> tuple[bool, str]:
    """``(ok, reason)``: exit 0 and exactly one ``preflight`` line naming this program."""
    if result.returncode != 0:
        return False, "exit_status"
    try:
        output = parse_cli_output(result.stdout)
    except (ValueError, RunnerRefused):
        return False, "output_unparsed"
    if output.unadmitted:
        return False, "line_shape"
    lines = [line for line in output.results if line.command == "preflight"]
    if len(output.results) != 1 or len(lines) != 1:
        return False, "result_count"
    fields = lines[0].fields
    if fields.get("program") != program.name or fields.get("ok") is not True:
        return False, "result_fields"
    return True, "ok"


def preflight(
    pins_path: Path,
    *,
    runner: CommandRunner = subprocess_runner,
    base_environ: Mapping[str, str] | None = None,
    programs: Sequence[PreflightProgram] | None = None,
) -> list[dict[str, object]]:
    """One ``martes.proving-preflight/1`` record per program (see the module docstring)."""
    pins = load_pins(_absolute(pins_path, "pins"))
    chosen = list(preflight_programs() if programs is None else programs)
    session = ProvingSession.start("S-14v")
    records: list[dict[str, object]] = []
    launcher = ComposeLauncher(
        session.canary, runner=runner, base_environ=base_environ, step_id=session.step_id
    )
    with launcher:
        for program in chosen:
            image = pins.get(program.image)
            if image is None:
                raise RunnerRefused("image_pin_missing", program.image)
            invocation = launcher.preflight_command(image, program.command, workdir=program.workdir)
            started = time.time()
            result = launcher.execute(invocation)
            ok, reason = judge_preflight(program, result)
            records.append(
                {
                    "schema": PREFLIGHT_SCHEMA,
                    "program": program.name,
                    "image": program.image,
                    "image_id": image,
                    "ok": ok,
                    "reason": reason,
                    "returncode": result.returncode,
                    "stdout_bytes": len(result.stdout),
                    "stderr_bytes": len(result.stderr),
                    "seconds": round(time.time() - started, 3),
                }
            )
    return records


# ---------------------------------------------------------------------- CLI


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m proving.runner")
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build", help="build the three images and write the pins file")
    b.add_argument("--step", required=True)
    b.add_argument("--pins-out", type=Path, required=True)
    b.add_argument("--pin", type=int, required=True)
    b.add_argument("--previous", type=Path, default=None)
    b.add_argument("--only", action="append", default=[], choices=list(BUILD_ORDER))
    b.add_argument("--no-cache", action="store_true")
    b.add_argument("--pull", action="store_true")
    v = sub.add_parser("live", help="run one step's live cases through the runner")
    v.add_argument("--step", required=True)
    v.add_argument("--pins", type=Path, required=True)
    v.add_argument("--site", type=Path, default=None)
    v.add_argument("--evidence", type=Path, required=True)
    v.add_argument("--case", action="append", default=[])
    p = sub.add_parser("preflight", help="start every container program offline")
    p.add_argument("--pins", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            record, output = build(
                args.step,
                args.pins_out,
                pin=args.pin,
                previous=args.previous,
                only=args.only,
                no_cache=args.no_cache,
                pull=args.pull,
            )
            sys.stderr.buffer.write(output)
            sys.stderr.flush()
            print(json.dumps(record, sort_keys=True))
            return 0 if record.get("pins") else 1
        if args.command == "live":
            plan = plan_live(
                args.step,
                pins=args.pins,
                site=args.site,
                evidence=args.evidence,
                cases=args.case,
            )
            returncode, _ = live(plan)
            return returncode
        records = preflight(args.pins)
        for record in records:
            print(json.dumps(record, sort_keys=True))
        return 0 if all(r["ok"] for r in records) else 1
    except RunnerRefused as refused:
        print(f"refused: {refused}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
