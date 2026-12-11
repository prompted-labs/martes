"""The opened host-only PT-10 run, driven end to end against the in-process loopback daemon.

These fixtures live beside ``proving.pt10`` -- not under ``tests/proving/cases/`` -- because the
case packages carry the S-53a network guard, whose lookup refusal rules out every real
``http.client`` read, even against a loopback port on a random free port (the read-only observer
connects by name resolution, and the guard refuses any name lookup). Nothing here touches port
11434: the guard's rule is honoured by construction, and the only server is the repo's own
in-process ``LoopbackDaemon`` double (``tests/unit/llm/llm_support.py``).

Why the driven fixture exists: attempt 2 of the S-65a re-run died at ``record_field_invalid:
note.value`` in ``open_model_run`` before a single classifier call, while every case-input
fixture constructed ``NotApplicableSinkSet`` directly and never opened a run. A fixture must
drive ``open_model_run`` itself: the real engine opens, the run's events write and validate, and
the ``sinks_not_applicable`` note reads back as the declaration token.

Offline: no daemon work (the double is test infrastructure), no docker, no member text.
"""

from __future__ import annotations

import asyncio
import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from proving.cases.pt10.assemble import HOST_ONLY_NOT_APPLICABLE, open_model_run
from proving.cases.pt10.inputs import INPUTS_SCHEMA, load_inputs
from proving.cases.pt10.pins import CHALLENGER_TAG, MANIFEST_DEV, MODEL_PINS, PRIMARY_TAG
from proving.pt10.records import event_line, read_events
from proving.runner.session import ProvingSession


def _llm_support() -> Any:
    path = Path(__file__).resolve().parents[2] / "unit" / "llm"
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))
    import llm_support  # noqa: PLC0415 - path inserted above, at test time

    return llm_support


class _ServedDaemon:
    """A ``LoopbackDaemon`` served on a background thread's own event loop.

    The read-only observer speaks blocking ``http.client``, so a daemon served on this thread's
    loop would deadlock it (the loop cannot answer while the call blocks); the product client is
    async and is indifferent to the arrangement. Set ``daemon.tags`` before entering.
    """

    def __init__(self, daemon: Any) -> None:
        self._daemon = daemon
        self._ready = threading.Event()
        self._closing = threading.Event()
        self._thread: threading.Thread | None = None

    def _serve(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        async def run() -> None:
            await self._daemon.__aenter__()
            self._ready.set()
            await asyncio.get_running_loop().run_in_executor(None, self._closing.wait)
            await self._daemon.__aexit__(None, None, None)

        loop.run_until_complete(run())

    def __enter__(self) -> Any:
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        assert self._ready.wait(10.0), "the loopback daemon did not serve in time"
        return self._daemon

    def __exit__(self, *exc: Any) -> None:
        self._closing.set()
        if self._thread is not None:
            self._thread.join(timeout=10.0)


def _inputs(tmp_path: Path) -> Any:
    """The run inputs of the host-only assembly (one pinned model; the bundle is optional).

    S-52a-r: configuration bodies are the labels alone -- the numeric seam carries no variant
    parameters (the same shape ``test_pt10_case_inputs`` pins; a retired parameter here would be
    refused, never ignored)."""
    document = {
        "schema": INPUTS_SCHEMA,
        "embedding_tag": "embeddinggemma-2:270m",
        "models": {
            PRIMARY_TAG: {"T-min": {}, "T-on": {}},
            CHALLENGER_TAG: {"T-min": {}, "T-on": {}},
        },
    }
    path = tmp_path / "pt10_inputs.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return load_inputs(tmp_path, path.name)


def test_open_model_run_records_the_token_note_and_the_records_validate(tmp_path: Path) -> None:
    """The drive: open ``open_model_run`` on the host-only path, then require the run's records
    to build and validate -- in particular the ``sinks_not_applicable`` note, which pre-fix was a
    336-character prose sentence and died at ``record_field_invalid: note.value``. The note reads
    back as the declaration token and passes the records validator again."""
    llm = _llm_support()
    document = _inputs(tmp_path)

    async def drive() -> list[dict[str, Any]]:
        session = ProvingSession.start("S-65a", staging_root=tmp_path / "session")
        harness = SimpleNamespace(session=session, staging=session.staging, streams=())
        with _ServedDaemon(llm.LoopbackDaemon()) as daemon:
            daemon.tags = [
                llm.tags_entry(PRIMARY_TAG, MODEL_PINS[PRIMARY_TAG]),
                llm.tags_entry("embeddinggemma-2:270m", "cd" * 32),
            ]
            with session.scope():
                host = await open_model_run(
                    harness,
                    document,
                    PRIMARY_TAG,
                    mode="dev",
                    manifest_path=MANIFEST_DEV,
                    out_dir=tmp_path / "out",
                    run_id=session.run_id,
                    endpoint=daemon.url,
                )
            try:
                return read_events(host.run.directory / "events.jsonl", "note")
            finally:
                await host.close()

    notes = asyncio.run(drive())
    assert len(notes) == 1
    note = notes[0]
    assert note["name"] == "sinks_not_applicable"
    assert note["value"] == "+".join(HOST_ONLY_NOT_APPLICABLE)
    # the records validator is the real entry point of the pre-fix refusal; re-check the row
    event_line("note", {"run_id": note["run_id"], "name": note["name"], "value": note["value"]})
