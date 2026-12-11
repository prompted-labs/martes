"""PT-0 legs in the test-runner container: the echo leg and the sink listings (plan S-15).

* ``echo`` -- PT-0's echo leg: the CP-D0 § 1 ``ServiceOverlay`` pinned now (live DNS, every answer
  checked against the refused set), the real C-04 transport with the overlay as its ``policy=``
  input, a credentialed ``POST`` to the echo host carrying every credential canary, and a
  recording capture of one uncredentialed ``GET`` through the capture layer (staged under the
  run's staging directory). The leg's own data directory is a sink: it is listed before and
  scanned after, and its ``test_overlay_active`` row is counted. The echo response is held in
  memory and counted for canaries; no byte of it is reported;
* ``sinks_snapshot`` / ``sinks_scan`` -- the before-listing and the scan of the tree members the
  container sees: the engine's data directory (``/sinks/data``, read-only) and its SDK
  ``data_dir``, the run's staging directory, and the proving receiver's payloads for this run
  only (``/received/<run id>/``; another run's directory is never listed). Paths and counts only.
"""

from __future__ import annotations

import json
from importlib import metadata
from pathlib import Path
from typing import Any, Final

from capture.capture import capture_calls, utc_stamp
from capture.recording import Provenance
from martes.audit import read_rows
from martes.egress import egress_client
from martes.obs.telemetry import sdk_data_dir
from martes.state import Database
from proving.cases.legs import LegContext, leg
from proving.overlay.overlay import ECHO_SERVICE_ID, TEST_OVERLAY_ACTIVE_KIND, ServiceOverlay
from proving.runner.ids import check_run_id
from proving.sinks.__main__ import snapshot_from_json, snapshot_to_json
from proving.sinks.enumerator import REQUIRED_KINDS, TREE_KINDS, SinkSet, TreeSink

__all__ = ["ENGINE_DATA", "RECEIVED", "echo", "sinks_scan", "sinks_snapshot"]

ENGINE_DATA: Final = Path("/sinks/data")
RECEIVED: Final = Path("/received")
CAPTURE_NAME: Final = "pt0-echo-uncredentialed"
CREDENTIAL_HEADERS: Final = (("x-api-key", "MARTES_MP_KEY"), ("authorization", "LOGFIRE_TOKEN"))


def received_run_dir(run_id: str) -> Path:
    """This run's receiver directory, ``/received/<run id>/``: the receiver writes one directory
    per run (deploy S-10 fixL2), and a case reads only its own; absent means zero records."""
    return RECEIVED / check_run_id(run_id)


def _container_trees(staging: Path, run_id: str) -> SinkSet:
    return SinkSet(
        [
            TreeSink("engine_data_dir", "data_dir", ENGINE_DATA),
            TreeSink("engine_sdk_data_dir", "sdk_data_dir", sdk_data_dir(ENGINE_DATA)),
            TreeSink("staging", "staging", staging),
            TreeSink("receiver", "receiver", received_run_dir(run_id)),
        ]
    )


def _members(spec: str) -> SinkSet:
    """``name=kind=path;...`` -- the tree members a host-side case names explicitly."""
    trees: list[TreeSink] = []
    for item in spec.split(";"):
        name, kind_text, path = item.split("=", 2)
        kind = next((k for k in REQUIRED_KINDS if k == kind_text and k in TREE_KINDS), None)
        if kind is None:
            raise ValueError("sink kind unknown")
        trees.append(TreeSink(name, kind, Path(path)))
    return SinkSet(trees)


def _sinks(ctx: LegContext) -> SinkSet:
    spec = ctx.args.get("members")
    return _members(spec) if spec else _container_trees(ctx.session.staging, ctx.run_id)


@leg
def sinks_snapshot(ctx: LegContext) -> dict[str, Any]:
    return {"snapshot": snapshot_to_json(_sinks(ctx).snapshot())}


@leg
def sinks_scan(ctx: LegContext) -> dict[str, Any]:
    before_doc = json.loads(Path(ctx.arg("before")).read_text(encoding="utf-8"))
    before = snapshot_from_json(before_doc["snapshot"])
    report = _sinks(ctx).scan(before, ctx.session.canaries(), partial=True)
    return {"scan": report.as_dict()}


@leg
async def echo(ctx: LegContext) -> dict[str, Any]:
    directory = ctx.data_directory()
    own = SinkSet(
        [
            TreeSink("runner_data_dir", "data_dir", directory.root),
            TreeSink("runner_sdk_data_dir", "sdk_data_dir", sdk_data_dir(directory.root)),
        ]
    )
    before = own.snapshot()
    database = Database.open(directory)
    result: dict[str, Any] = {}
    try:
        audit = ctx.session.audit_writer(database)
        overlay = await ServiceOverlay.pin(audit=audit)
        result["overlay"] = overlay.describe()
        canary = ctx.session.canary
        headers = {header: canary.value(name) for header, name in CREDENTIAL_HEADERS}
        headers["authorization"] = "Bearer " + headers["authorization"]
        body = json.dumps(dict(canary.items()), sort_keys=True).encode("utf-8")
        transport = overlay.transport(audit)
        async with egress_client(transport) as http:
            response = await http.post(
                overlay.url,
                content=body,
                headers={**headers, "content-type": "application/json"},
            )
            echoed = ctx.session.canaries().count_bytes(bytes(response.content))
            result.update(echo_status=response.status_code, echo_canary_matches=echoed)
            del response
        captured_on, captured_at = utc_stamp()
        provenance = Provenance(
            service=ECHO_SERVICE_ID,
            zone="service",
            step_id=ctx.session.step_id,
            run_id=ctx.run_id,
            captured_on=captured_on,
            captured_at=captured_at,
            version=metadata.version("martes"),
        )
        capture_transport = overlay.transport(audit)
        with capture_calls(
            capture_transport,
            name=CAPTURE_NAME,
            provenance=provenance,
            persist_text="allowed",
            payload_class="none",
        ) as session:
            async with egress_client(capture_transport) as http:
                captured = await http.get(overlay.url)
                result["capture_status"] = captured.status_code
                del captured
        result["capture_hops"] = len(session.recording().hops)
        result["capture_name"] = CAPTURE_NAME
        result["overlay_rows"] = len(
            read_rows(database, ctx.session.canary.audit_key(), kind=TEST_OVERLAY_ACTIVE_KIND)
        )
    finally:
        database.close()
    result["runner_scan"] = own.scan(before, ctx.session.canaries(), partial=True).as_dict()
    return result
