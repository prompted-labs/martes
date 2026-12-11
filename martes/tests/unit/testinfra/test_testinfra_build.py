"""S28-05 / D4 / L4 offline tests: the image build entry (``python -m proving.runner build``).

No docker command runs. ``FakeDocker`` keeps a tag table and image documents. The tests check:

* the exact argv of every command: ``docker build`` with attestations off, ``docker image
  inspect``, and ``docker tag``. Commands run in a fixed order, from ``martes/``, with an
  allowlisted canary-only environment;
* the engine tag is checked before and after the test-runner build;
* an image whose ``content/1`` equals the previous pin's gets its previous image id back
  (``restored``). ``--only`` carries the other kinds forward only when their tag still holds
  the previous id and content. Any mismatch is refused;
* every pinned image is tagged ``:pin-<n>`` (previous and new), and nothing is deleted;
* the v2 pins file and the images record are written once, the pins file is still readable
  by ``ImagePins``, and nothing is written on a failed or drifting build.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from testinfra_helpers import FakeDocker, image_document, image_id

from proving.cases.harness import ImagePins
from proving.runner import (
    CANARY_CREDENTIALS,
    CanaryEnvironment,
    ComposeLauncher,
    RunnerRefused,
)
from proving.runner.__main__ import BUILD_SCHEMA, build, main
from proving.runner.compose import MARTES_ROOT
from proving.runner.pins import (
    IDENTITY_FORM,
    PINS_SCHEMA,
    content_of,
    load_pin_document,
    load_pins,
    same_content,
)

CALLER_ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/Users/someone",
    "DOCKER_CONTEXT": "desktop-linux",
    "MARTES_SECRETS_FILE": "/Users/someone/elsewhere/secrets",
    "COMPOSE_ENV_FILES": "/Users/someone/elsewhere/secrets",
    "COMPOSE_PROFILES": "everything",
    "MARTES_MP_KEY": "mp-real-0123456789abcdefghijklmnopqrstuv",
}
REFS = {
    "engine": "martes-engine:m0",
    "test_runner": "martes-test-runner:m0",
    "otlp_receiver": "martes-otlp-receiver:m0",
    "parser": "martes-parser:m0",
    "qdrant": "martes-qdrant:m0",
}
REPOS = {kind: ref.split(":")[0] for kind, ref in REFS.items()}
LAYERS = {
    "engine": (image_id("a"), image_id("b")),
    "test_runner": (image_id("a"), image_id("b"), image_id("c")),
    "otlp_receiver": (image_id("d"),),
    "parser": (image_id("e"),),
    "qdrant": (image_id("a"), image_id("c")),
}
NEW = {
    "engine": image_id("1"),
    "test_runner": image_id("2"),
    "otlp_receiver": image_id("3"),
    "parser": image_id("7"),
    "qdrant": image_id("0"),
}
OLD = {
    "engine": image_id("4"),
    "test_runner": image_id("5"),
    "otlp_receiver": image_id("6"),
    "parser": image_id("8"),
    "qdrant": image_id("f"),
}
NO_ATTEST = ["--provenance=false", "--sbom=false"]


def _builder(
    new: dict[str, str] | None = None, layers: dict[str, tuple[str, ...]] | None = None
) -> FakeDocker:
    """Each ``docker build -t <ref>`` points <ref> at ``new[kind]``, an image with
    ``layers[kind]`` and a fresh ``Created`` (a rebuild never copies the timestamp)."""
    docker = FakeDocker()
    ids, contents = dict(new or NEW), dict(layers or LAYERS)

    def effect(kind: str) -> Callable[[], None]:
        def apply() -> None:
            docker.images[ids[kind]] = image_document(contents[kind], created="2026-12-01T00:00Z")
            docker.tags[REFS[kind]] = ids[kind]

        return apply

    def builds(ref: str) -> Callable[[tuple[str, ...]], bool]:
        return lambda c: c[1] == "build" and ref in c

    for kind, ref in REFS.items():
        docker.effects.append((builds(ref), effect(kind)))
    return docker


def _old_images(docker: FakeDocker, kinds: tuple[str, ...] = tuple(REFS)) -> None:
    """Pin N-1's images on the host, tagged :m0, with the same content as LAYERS."""
    for kind in kinds:
        docker.images[OLD[kind]] = image_document(LAYERS[kind], created="2026-11-20T00:00Z")
        docker.tags[REFS[kind]] = OLD[kind]


def _previous_v2(tmp_path: Path, pin: int = 3, first: int = 2) -> Path:
    images = {}
    for kind in REFS:
        content = content_of(image_document(LAYERS[kind]))
        images[kind] = {
            "image_id": OLD[kind],
            "content": content.digest,
            "content_first_pin": first,
            "pin_tag": f"{REPOS[kind]}:pin-{pin}",
            "source": "built",
            "summary": dict(content.summary),
        }
    document = {
        **OLD,
        "pins_schema": PINS_SCHEMA,
        "identity_form": IDENTITY_FORM,
        "pin": pin,
        "images": images,
    }
    path = tmp_path / f"pins-{pin}.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


def _previous_v1(tmp_path: Path) -> Path:
    path = tmp_path / "pins-legacy.json"
    path.write_text(json.dumps(OLD), encoding="utf-8")
    return path


def _build_argv(kind: str, extra: list[str] | None = None) -> tuple[str, ...]:
    files = {
        "engine": "deploy/engine/Dockerfile",
        "test_runner": "deploy/test-runner/Dockerfile",
        "otlp_receiver": "deploy/otlp-receiver/Dockerfile",
        "parser": "deploy/parser/Dockerfile",
        "qdrant": "deploy/qdrant/Dockerfile",
    }
    context = (
        ["--build-context", "engine_image=docker-image://martes-engine:m0"]
        if kind == "test_runner"
        else []
    )
    return (
        "docker",
        "build",
        "-f",
        str(MARTES_ROOT / files[kind]),
        "-t",
        REFS[kind],
        *NO_ATTEST,
        *context,
        *(extra or []),
        str(MARTES_ROOT),
    )


def _inspect(ref: str) -> tuple[str, ...]:
    return ("docker", "image", "inspect", "--format", "{{json .}}", ref)


def _mutating(docker: FakeDocker) -> list[tuple[str, ...]]:
    return [c for c in docker.calls if c[1] in ("build", "tag")]


# ---------------------------------------------------------------------- the first v2 pin


def test_first_pin_exact_commands_pins_and_images_record(tmp_path: Path) -> None:
    docker = _builder()
    pins_out = tmp_path / "image_pins.json"
    record, output = build("S-14p", pins_out, pin=1, runner=docker, base_environ=CALLER_ENV)
    assert _mutating(docker) == [
        _build_argv("engine"),
        _build_argv("test_runner"),
        _build_argv("otlp_receiver"),
        _build_argv("parser"),
        _build_argv("qdrant"),
        ("docker", "tag", NEW["engine"], "martes-engine:pin-1"),
        ("docker", "tag", NEW["test_runner"], "martes-test-runner:pin-1"),
        ("docker", "tag", NEW["otlp_receiver"], "martes-otlp-receiver:pin-1"),
        ("docker", "tag", NEW["parser"], "martes-parser:pin-1"),
        ("docker", "tag", NEW["qdrant"], "martes-qdrant:pin-1"),
    ]
    reads = [c for c in docker.calls if c[1] == "image"]
    assert reads[:3] == [
        _inspect("martes-engine:m0"),
        ("docker", "image", "ls", "--no-trunc", "--format", "{{.ID}}", "martes-engine:m0"),
        ("docker", "image", "ls", "--no-trunc", "--format", "{{.ID}}", "martes-engine:m0"),
    ]
    document = load_pin_document(pins_out)
    assert document.identity_form == IDENTITY_FORM and document.pin == 1
    assert dict(document.ids) == NEW
    assert load_pins(pins_out) == NEW
    assert ImagePins.load(pins_out).pins == NEW  # the case harness still reads a v2 file
    for kind, image in document.images.items():
        assert image.source == "built" and image.content_first_pin == 1
        assert image.content == content_of(image_document(LAYERS[kind])).digest
        assert image.pin_tag == f"{REPOS[kind]}:pin-1"
        assert image.summary["env_names"] == ["PATH", "PYTHONDONTWRITEBYTECODE"]
    assert record["schema"] == BUILD_SCHEMA and record["pin"] == 1
    assert record["pins"] == NEW and record["previous_absent"] == []
    assert record["commands"] == [list(c) for c in _mutating(docker)]
    assert record["returncodes"] == [0] * 10
    text = (tmp_path / "image_pins.images.txt").read_text(encoding="utf-8")
    assert record["images_path"] == str(tmp_path / "image_pins.images.txt")
    assert text.startswith("# martes image pin 1 (image_id+content/1)\n")
    assert all(NEW[kind] in text for kind in REFS)
    assert "/usr/local/bin" not in text  # env names only, never values
    assert output == b""
    for env in docker.envs:
        assert "MARTES_SECRETS_FILE" not in env
        assert [k for k in env if k.startswith("COMPOSE_")] == ["COMPOSE_DISABLE_ENV_FILE"]
        assert set(CANARY_CREDENTIALS) <= set(env)
        assert all("mp-real" not in v for v in env.values())
    assert all(docker.envs[0][n] not in json.dumps(record) for n in CANARY_CREDENTIALS)
    assert not any(c[1] in ("rmi", "rm") or c[1:3] == ("image", "rm") for c in docker.calls)


def test_build_flags(tmp_path: Path) -> None:
    docker = _builder()
    build("S-14p", tmp_path / "p.json", pin=1, no_cache=True, pull=True, runner=docker)
    for call in (c for c in docker.calls if c[1] == "build"):
        assert call[6:8] == ("--provenance=false", "--sbom=false")
        assert call[-3:] == ("--no-cache", "--pull", str(MARTES_ROOT))


# ---------------------------------------------------------------------- restore and carry forward


@pytest.mark.parametrize("form", ["v2", "v1"])
def test_unchanged_content_gets_its_previous_id_back(tmp_path: Path, form: str) -> None:
    docker = _builder()
    _old_images(docker)
    previous = _previous_v2(tmp_path) if form == "v2" else _previous_v1(tmp_path)
    pins_out = tmp_path / "pins-4.json"
    record, _ = build("S-14p", pins_out, pin=4, previous=previous, runner=docker)
    tags = docker.tag_calls()
    # previous images protected first, then each rebuild given its old id back, then pin-4
    assert tags[:5] == [
        (OLD["engine"], "martes-engine:pin-3"),
        (OLD["otlp_receiver"], "martes-otlp-receiver:pin-3"),
        (OLD["parser"], "martes-parser:pin-3"),
        (OLD["qdrant"], "martes-qdrant:pin-3"),
        (OLD["test_runner"], "martes-test-runner:pin-3"),
    ]
    assert tags[5:7] == [
        (NEW["engine"], "martes-engine:pin-4-rebuilt"),
        (OLD["engine"], "martes-engine:m0"),
    ]
    assert tags[-5:] == [
        (OLD["engine"], "martes-engine:pin-4"),
        (OLD["test_runner"], "martes-test-runner:pin-4"),
        (OLD["otlp_receiver"], "martes-otlp-receiver:pin-4"),
        (OLD["parser"], "martes-parser:pin-4"),
        (OLD["qdrant"], "martes-qdrant:pin-4"),
    ]
    document = load_pin_document(pins_out)
    assert dict(document.ids) == OLD
    assert {k: i.source for k, i in document.images.items()} == dict.fromkeys(REFS, "restored")
    first = 2 if form == "v2" else 3
    assert {i.content_first_pin for i in document.images.values()} == {first}
    assert all(docker.tags[REFS[k]] == OLD[k] for k in REFS)
    assert all(docker.tags[f"{REPOS[k]}:pin-3"] == OLD[k] for k in REFS)
    assert NEW["engine"] in docker.images  # the rebuilt copy keeps a name; nothing is deleted
    assert record["previous_pin"] == 3
    text = Path(str(record["images_path"])).read_text(encoding="utf-8")
    assert "engine=True" in text and "test_runner=True" in text


def test_the_test_runner_is_built_from_the_restored_engine(tmp_path: Path) -> None:
    docker = _builder()
    _old_images(docker)
    seen: list[str] = []
    docker.effects.insert(
        0,
        (
            lambda c: c[1] == "build" and "martes-test-runner:m0" in c,
            lambda: seen.append(docker.tags["martes-engine:m0"]),
        ),
    )
    build("S-14p", tmp_path / "p.json", pin=4, previous=_previous_v2(tmp_path), runner=docker)
    assert seen == [OLD["engine"]]


@pytest.mark.parametrize(
    ("change", "value"),
    [
        ("layers", (image_id("a"), image_id("e"))),
        ("user", "0:0"),
        ("env", ("PATH=/usr/bin", "PYTHONDONTWRITEBYTECODE=1", "EXTRA=1")),
        ("env_value", ("PATH=/other", "PYTHONDONTWRITEBYTECODE=1")),
        ("workdir", "/"),
        ("entrypoint", ("sh",)),
    ],
)
def test_a_real_content_change_is_a_new_pin_identity(
    tmp_path: Path, change: str, value: Any
) -> None:
    base = image_document(LAYERS["engine"])
    kwargs: dict[str, Any] = {change if change != "env_value" else "env": value}
    if change == "layers":
        changed = image_document(value)
    else:
        changed = image_document(LAYERS["engine"], **kwargs)
    assert content_of(changed).digest != content_of(base).digest
    docker = _builder()
    _old_images(docker)
    docker.effects.append(
        (
            lambda c: c[1] == "build" and "martes-engine:m0" in c,
            lambda: docker.images.__setitem__(NEW["engine"], changed),
        )
    )
    pins_out = tmp_path / "p.json"
    build("S-14p", pins_out, pin=4, previous=_previous_v2(tmp_path), runner=docker)
    engine = load_pin_document(pins_out).images["engine"]
    assert (engine.image_id, engine.source, engine.content_first_pin) == (NEW["engine"], "built", 4)
    assert (NEW["engine"], "martes-engine:m0") not in docker.tag_calls()


def test_timestamps_are_not_content() -> None:
    a = image_document(LAYERS["engine"], created="2026-01-01T00:00Z")
    b = image_document(LAYERS["engine"], created="2026-12-31T00:00Z")
    assert content_of(a).digest == content_of(b).digest


def test_only_builds_the_named_kind_and_carries_the_rest(tmp_path: Path) -> None:
    docker = _builder()
    _old_images(docker)
    pins_out = tmp_path / "p.json"
    previous = _previous_v2(tmp_path)
    record, _ = build(
        "S-14p", pins_out, pin=4, previous=previous, only=["test_runner"], runner=docker
    )
    assert [c for c in docker.calls if c[1] == "build"] == [_build_argv("test_runner")]
    document = load_pin_document(pins_out)
    sources = {k: i.source for k, i in document.images.items()}
    assert sources == {
        "engine": "carried",
        "test_runner": "restored",
        "otlp_receiver": "carried",
        "parser": "carried",
        "qdrant": "carried",
    }
    assert document.ids["engine"] == OLD["engine"]
    assert record["only"] == ["test_runner"]


def test_only_with_new_test_runner_content(tmp_path: Path) -> None:
    docker = _builder(layers={**LAYERS, "test_runner": (image_id("a"), image_id("f"))})
    _old_images(docker)
    pins_out = tmp_path / "p.json"
    build(
        "S-14p",
        pins_out,
        pin=4,
        previous=_previous_v2(tmp_path),
        only=["test_runner"],
        runner=docker,
    )
    document = load_pin_document(pins_out)
    assert document.ids == {**OLD, "test_runner": NEW["test_runner"]}
    assert document.images["test_runner"].content_first_pin == 4
    assert document.images["engine"].content_first_pin == 2
    previous = load_pin_document(tmp_path / "pins-3.json")
    assert same_content(previous, document) == {
        "engine": True,
        "test_runner": False,
        "otlp_receiver": True,
        "parser": True,
        "qdrant": True,
    }


def test_carry_forward_refuses_a_moved_tag(tmp_path: Path) -> None:
    docker = _builder()
    _old_images(docker)
    docker.images[image_id("9")] = image_document(LAYERS["engine"])
    docker.tags["martes-engine:m0"] = image_id("9")  # same content, different id: not carried
    pins_out = tmp_path / "p.json"
    with pytest.raises(RunnerRefused) as caught:
        build(
            "S-14p",
            pins_out,
            pin=4,
            previous=_previous_v2(tmp_path),
            only=["test_runner"],
            runner=docker,
        )
    assert (caught.value.reason_code, caught.value.name) == ("carry_forward_mismatch", "engine")
    assert not pins_out.exists()
    assert [c for c in docker.calls if c[1] == "build"] == []


def test_previous_content_changed_on_the_host_is_refused(tmp_path: Path) -> None:
    docker = _builder()
    _old_images(docker)
    docker.images[OLD["engine"]] = image_document(LAYERS["engine"], user="0:0")
    with pytest.raises(RunnerRefused) as caught:
        build("S-14p", tmp_path / "p.json", pin=4, previous=_previous_v2(tmp_path), runner=docker)
    assert (caught.value.reason_code, caught.value.name) == (
        "previous_pin_content_mismatch",
        "engine",
    )
    assert docker.tag_calls() == []


def test_an_absent_previous_image_is_listed_and_rebuilt(tmp_path: Path) -> None:
    docker = _builder()
    _old_images(docker, ("test_runner", "otlp_receiver"))
    pins_out = tmp_path / "p.json"
    record, _ = build("S-14p", pins_out, pin=4, previous=_previous_v2(tmp_path), runner=docker)
    assert record["previous_absent"] == ["engine", "parser", "qdrant"]
    engine = load_pin_document(pins_out).images["engine"]
    assert (engine.image_id, engine.source, engine.content_first_pin) == (NEW["engine"], "built", 4)
    with pytest.raises(RunnerRefused) as caught:
        build(
            "S-14p",
            tmp_path / "q.json",
            pin=5,
            previous=_previous_v2(tmp_path, pin=4),
            only=["otlp_receiver"],
            runner=_builder(),
        )
    assert caught.value.reason_code == "carry_forward_mismatch"


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"pin": 0}, "pin_number_invalid"),
        ({"pin": 10000}, "pin_number_invalid"),
        ({"pin": 3, "previous": "v2"}, "pin_not_after_previous"),
        ({"pin": 4, "only": ["engine"]}, "only_needs_previous"),
        ({"pin": 4, "only": ["bogus"], "previous": "v2"}, "build_kind_unknown"),
    ],
)
def test_bad_build_requests_are_refused(
    tmp_path: Path, kwargs: dict[str, Any], reason: str
) -> None:
    if kwargs.get("previous") == "v2":
        kwargs["previous"] = _previous_v2(tmp_path)
    docker = _builder()
    with pytest.raises(RunnerRefused) as caught:
        build("S-14p", tmp_path / "p.json", runner=docker, **kwargs)
    assert caught.value.reason_code == reason
    assert docker.calls == []


# ---------------------------------------------------------------------- drift and failure


def test_engine_retagged_by_the_test_runner_build_writes_no_pins(tmp_path: Path) -> None:
    docker = _builder()
    docker.images[image_id("9")] = image_document(LAYERS["engine"])
    docker.effects.append(
        (
            lambda c: c[1] == "build" and "martes-test-runner:m0" in c,
            lambda: docker.tags.__setitem__("martes-engine:m0", image_id("9")),
        )
    )
    pins_out = tmp_path / "p.json"
    with pytest.raises(RunnerRefused) as caught:
        build("S-14p", pins_out, pin=1, runner=docker)
    assert caught.value.reason_code == "engine_changed_during_build"
    assert not pins_out.exists()


def test_engine_retagged_by_the_receiver_build_writes_no_pins(tmp_path: Path) -> None:
    docker = _builder()
    docker.images[image_id("9")] = image_document(LAYERS["engine"])
    docker.effects.append(
        (
            lambda c: c[1] == "build" and "martes-otlp-receiver:m0" in c,
            lambda: docker.tags.__setitem__("martes-engine:m0", image_id("9")),
        )
    )
    pins_out = tmp_path / "p.json"
    with pytest.raises(RunnerRefused) as caught:
        build("S-14p", pins_out, pin=1, runner=docker)
    assert caught.value.reason_code == "image_changed_during_build"
    assert not pins_out.exists()


def test_a_pin_tag_that_does_not_land_writes_no_pins(tmp_path: Path) -> None:
    docker = _builder()
    docker.answers.append((lambda c: c[1] == "tag" and c[3].endswith(":pin-1"), (1, b"", b"x")))
    pins_out = tmp_path / "p.json"
    with pytest.raises(RunnerRefused) as caught:
        build("S-14p", pins_out, pin=1, runner=docker)
    assert caught.value.reason_code in ("tag_failed", "pin_tag_mismatch")
    assert not pins_out.exists()


def test_failed_build_stops_and_writes_no_pins(tmp_path: Path) -> None:
    docker = _builder()
    docker.answers.append(
        (lambda c: c[1] == "build" and "martes-test-runner:m0" in c, (1, b"", b"err"))
    )
    pins_out = tmp_path / "p.json"
    record, output = build("S-14p", pins_out, pin=1, runner=docker)
    assert record["failed"] == "test_runner" and record["pins"] is None
    assert record["returncodes"] == [0, 1]
    assert output == b"err"
    assert not pins_out.exists()


@pytest.mark.parametrize("existing", ["p.json", "p.images.txt"])
def test_existing_pins_or_images_file_is_never_overwritten(tmp_path: Path, existing: str) -> None:
    (tmp_path / existing).write_text("{}", encoding="utf-8")
    docker = _builder()
    with pytest.raises(RunnerRefused) as caught:
        build("S-14p", tmp_path / "p.json", pin=1, runner=docker)
    assert caught.value.reason_code == "pins_file_exists"
    assert docker.calls == []


@pytest.mark.parametrize("step", ["S-15", "S-14v", "S-20"])
def test_build_only_for_the_pin_step(step: str, tmp_path: Path) -> None:
    with pytest.raises(RunnerRefused) as caught:
        build(step, tmp_path / "p.json", pin=1, runner=_builder())
    assert caught.value.reason_code == "build_step_refused"


# ---------------------------------------------------------------------- the launcher commands


def test_docker_build_and_tag_are_refused_on_a_secrets_launcher(
    canary: CanaryEnvironment, tmp_path: Path
) -> None:
    launcher = ComposeLauncher(
        canary,
        runner=FakeDocker(),
        base_environ=CALLER_ENV,
        step_id="S-20",
        secrets_file=tmp_path / "never-created",
    )
    with launcher:
        with pytest.raises(RunnerRefused) as built:
            launcher.docker_build("engine")
        with pytest.raises(RunnerRefused) as tagged:
            launcher.tag_command(NEW["engine"], "martes-engine:pin-1")
        assert built.value.reason_code == tagged.value.reason_code == "build_with_secrets_file"


@pytest.mark.parametrize(
    "target",
    [
        "qdrant/qdrant:v1.20.1",
        "martes-engine:latest",
        "martes-engine:pin-0",
        "martes-other:m0",
        "martes-engine",
        image_id("7"),
    ],
)
def test_tag_targets_are_martes_own_tags_only(canary: CanaryEnvironment, target: str) -> None:
    with ComposeLauncher(canary, runner=FakeDocker(), base_environ=CALLER_ENV) as launcher:
        with pytest.raises(RunnerRefused) as caught:
            launcher.tag_command(NEW["engine"], target)
        assert caught.value.reason_code == "image_reference_invalid"
        with pytest.raises(RunnerRefused):
            launcher.tag_command("martes-engine:m0", "martes-engine:pin-1")
        assert launcher.tag_command(NEW["engine"], "martes-engine:pin-12-rebuilt").argv == (
            "docker",
            "tag",
            NEW["engine"],
            "martes-engine:pin-12-rebuilt",
        )


@pytest.mark.parametrize("ref", ["qdrant/qdrant:v1.20.1", "martes-engine:latest", "x;y"])
def test_inspect_is_for_martes_images_only(canary: CanaryEnvironment, ref: str) -> None:
    with ComposeLauncher(canary, runner=FakeDocker(), base_environ=CALLER_ENV) as launcher:
        with pytest.raises(RunnerRefused):
            launcher.image_inspect_command(ref)


@pytest.mark.parametrize(
    "stdout", [b"not json", b"[]", b"[{}, {}]", b'[{"Id": "x"}]', b'{"Id": 1}']
)
def test_an_unparsed_inspect_document_is_refused(canary: CanaryEnvironment, stdout: bytes) -> None:
    docker = FakeDocker()
    docker.answers.append((lambda c: c[1:3] == ("image", "inspect"), (0, stdout, b"")))
    with ComposeLauncher(canary, runner=docker, base_environ=CALLER_ENV) as launcher:
        if stdout == b"[]":
            with pytest.raises(RunnerRefused):
                launcher.image_content("martes-engine:m0")
            return
        with pytest.raises(RunnerRefused) as caught:
            launcher.image_content("martes-engine:m0")
        assert caught.value.reason_code == "image_inspect_invalid"


def test_compose_build_and_run_are_refused(canary: CanaryEnvironment) -> None:
    with ComposeLauncher(canary, runner=FakeDocker(), base_environ=CALLER_ENV) as launcher:
        for words in (["build"], ["build", "engine"], ["run", "engine", "true"]):
            with pytest.raises(RunnerRefused) as caught:
                launcher.compose(words)
            assert caught.value.reason_code == "subcommand_refused"
        with pytest.raises(RunnerRefused):
            launcher.docker_build("bogus")


@pytest.mark.parametrize("site", ["/srv/martes/.env", "/srv/martes/site.env", "/srv/key.pem"])
def test_env_style_site_config_is_refused(canary: CanaryEnvironment, site: str) -> None:
    with pytest.raises(RunnerRefused) as caught:
        ComposeLauncher(canary, base_environ=CALLER_ENV, passthrough={"MARTES_SITE_CONFIG": site})
    assert caught.value.reason_code == "site_config_name_refused"


def test_build_cli_refuses_a_bad_step(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    argv = ["build", "--step", "not-a-step", "--pin", "1", "--pins-out", str(tmp_path / "p")]
    assert main(argv) == 2
    captured = capsys.readouterr()
    assert captured.out == "" and "refused" in captured.err


def test_build_cli_needs_a_pin_number(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        main(["build", "--step", "S-14p", "--pins-out", str(tmp_path / "p")])


def test_a_reproducible_rebuild_keeps_its_id_without_a_retag(tmp_path: Path) -> None:
    """With attestations off a fully cached rebuild can return the very same id: nothing moves."""
    docker = _builder(new=dict(OLD))
    _old_images(docker)
    pins_out = tmp_path / "p.json"
    build("S-14p", pins_out, pin=4, previous=_previous_v2(tmp_path), runner=docker)
    document = load_pin_document(pins_out)
    assert dict(document.ids) == OLD
    assert {i.source for i in document.images.values()} == {"built"}
    assert {i.content_first_pin for i in document.images.values()} == {2}
    assert not any(target.endswith(("-rebuilt", ":m0")) for _, target in docker.tag_calls())


def test_v2_pins_shape_is_checked(tmp_path: Path) -> None:
    good = json.loads(_previous_v2(tmp_path).read_text(encoding="utf-8"))
    bad_cases = []
    for keys, value in (
        (("identity_form",), "image_id"),
        (("pins_schema",), "martes.proving-pins/1"),
        (("pin",), 0),
        (("images", "engine", "image_id"), OLD["test_runner"]),
        (("images", "engine", "content_first_pin"), 4),
        (("images", "engine", "pin_tag"), "martes-engine:pin-2"),
        (("images", "engine", "source"), "guessed"),
        (("images", "engine", "content"), "sha256:short"),
    ):
        doc = json.loads(json.dumps(good))
        target = doc
        for key in keys[:-1]:
            target = target[key]
        target[keys[-1]] = value
        bad_cases.append(doc)
    missing = json.loads(json.dumps(good))
    del missing["images"]["otlp_receiver"]
    bad_cases.append(missing)
    for n, doc in enumerate(bad_cases):
        path = tmp_path / f"bad-{n}.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(RunnerRefused) as caught:
            load_pin_document(path)
        assert caught.value.reason_code == "image_pins_invalid", doc


def _inspect_answer(doc_id: str, **changes: Any) -> tuple[int, bytes, bytes]:
    doc = {"Id": doc_id, **image_document(LAYERS["engine"], **changes)}
    return 0, (json.dumps([doc]) + "\n").encode(), b""


def test_a_previous_image_answering_with_another_id_is_refused(tmp_path: Path) -> None:
    docker = _builder()
    _old_images(docker)
    docker.answers.append((lambda c: c == _inspect(OLD["engine"]), _inspect_answer(image_id("8"))))
    with pytest.raises(RunnerRefused) as caught:
        build("S-14p", tmp_path / "p.json", pin=4, previous=_previous_v2(tmp_path), runner=docker)
    assert (caught.value.reason_code, caught.value.name) == ("previous_pin_id_mismatch", "engine")


def test_carry_forward_refuses_changed_content_under_the_same_id(tmp_path: Path) -> None:
    docker = _builder()
    _old_images(docker)
    docker.answers.append(
        (lambda c: c == _inspect("martes-engine:m0"), _inspect_answer(OLD["engine"], user="0:0"))
    )
    with pytest.raises(RunnerRefused) as caught:
        build(
            "S-14p",
            tmp_path / "p.json",
            pin=4,
            previous=_previous_v2(tmp_path),
            only=["test_runner"],
            runner=docker,
        )
    assert (caught.value.reason_code, caught.value.name) == ("carry_forward_mismatch", "engine")


def test_a_restore_tag_that_does_not_land_is_refused(tmp_path: Path) -> None:
    docker = _builder()
    _old_images(docker)
    docker.answers.append(
        (lambda c: c == ("docker", "tag", OLD["engine"], "martes-engine:m0"), (0, b"", b""))
    )
    pins_out = tmp_path / "p.json"
    with pytest.raises(RunnerRefused) as caught:
        build("S-14p", pins_out, pin=4, previous=_previous_v2(tmp_path), runner=docker)
    assert (caught.value.reason_code, caught.value.name) == ("restore_failed", "engine")
    assert not pins_out.exists()


def test_a_pin_tag_answered_ok_but_not_landed_is_refused(tmp_path: Path) -> None:
    docker = _builder()
    docker.answers.append(
        (lambda c: c == ("docker", "tag", NEW["engine"], "martes-engine:pin-1"), (0, b"", b""))
    )
    pins_out = tmp_path / "p.json"
    with pytest.raises(RunnerRefused) as caught:
        build("S-14p", pins_out, pin=1, runner=docker)
    assert (caught.value.reason_code, caught.value.name) == ("pin_tag_mismatch", "engine")
    assert not pins_out.exists()


# ---------------------------------------------------------------------- deferred (fixL5)


def _carry_engine(tmp_path: Path, docker: FakeDocker) -> RunnerRefused:
    with pytest.raises(RunnerRefused) as caught:
        build(
            "S-14p",
            tmp_path / "p.json",
            pin=4,
            previous=_previous_v2(tmp_path),
            only=["test_runner"],
            runner=docker,
        )
    return caught.value


def test_carry_forward_refuses_a_changed_cmd_under_the_same_id(tmp_path: Path) -> None:
    assert (
        content_of(image_document(LAYERS["engine"], cmd=("serve",))).digest
        != content_of(image_document(LAYERS["engine"])).digest
    )
    docker = _builder()
    _old_images(docker)
    docker.answers.append(
        (lambda c: c == _inspect("martes-engine:m0"), _inspect_answer(OLD["engine"], cmd=("x",)))
    )
    refused = _carry_engine(tmp_path, docker)
    assert (refused.reason_code, refused.name) == ("carry_forward_mismatch", "engine")


def test_carry_forward_refuses_a_changed_layer_order(tmp_path: Path) -> None:
    reordered = image_document(tuple(reversed(LAYERS["engine"])))
    assert content_of(reordered).digest != content_of(image_document(LAYERS["engine"])).digest
    docker = _builder()
    _old_images(docker)
    answer = (0, (json.dumps([{"Id": OLD["engine"], **reordered}]) + "\n").encode(), b"")
    docker.answers.append((lambda c: c == _inspect("martes-engine:m0"), answer))
    refused = _carry_engine(tmp_path, docker)
    assert (refused.reason_code, refused.name) == ("carry_forward_mismatch", "engine")


def test_carry_forward_refuses_an_absent_m0_tag(tmp_path: Path) -> None:
    docker = _builder()
    _old_images(docker)
    del docker.tags["martes-engine:m0"]
    refused = _carry_engine(tmp_path, docker)
    assert (refused.reason_code, refused.name) == ("carry_forward_mismatch", "engine")
    assert [c for c in docker.calls if c[1] == "build"] == []
