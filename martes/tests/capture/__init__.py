"""The capture tool and the test-only replay transport (plan S-12b; design T-5, T-8).

**Test code only.** Lives under ``martes/tests/``, which the engine image never holds (S-10
image scan) and no product module imports (S-11 CS-P1). Imported as ``capture`` because pytest
puts ``martes/tests/`` on ``sys.path``.

* ``capture_calls`` -- record one transport's hops into staging (refuses ``persist_text: never``
  and request-derived calls; drops auth headers and contact parameters);
* ``promote`` -- staging -> ``recordings/<step_id>/`` after the in-memory credential check;
* ``ReplayTransport`` / ``install_replay`` -- answer a live transport's wire hops from recordings;
* ``Provenance`` / ``Recording`` / ``parse_recording`` -- the ``martes.recording/1`` format.
"""

from capture.capture import (
    CAPTURE_LANES,
    CAPTURE_OFF_LANES,
    LANE_ENV,
    STAGING_ROOT,
    CaptureRefused,
    CaptureSession,
    capture_calls,
    capture_lane,
    capture_lane_refusal,
    utc_stamp,
)
from capture.promote import RECORDINGS_ROOT, PromotionRefused, promote
from capture.recording import (
    RECORDING_SCHEMA,
    Body,
    Hop,
    Provenance,
    Recording,
    RecordingInvalid,
    parse_recording,
)
from capture.replay import ReplayMiss, ReplayTransport, install_replay, load_recordings
from capture.scrub import (
    ORIGIN_PLACEHOLDER,
    credential_hits,
    key_named_flag,
    key_named_hits,
    never_fixture_hits,
    redact_origin,
)

__all__ = [
    "CAPTURE_LANES",
    "CAPTURE_OFF_LANES",
    "LANE_ENV",
    "ORIGIN_PLACEHOLDER",
    "RECORDINGS_ROOT",
    "RECORDING_SCHEMA",
    "STAGING_ROOT",
    "Body",
    "CaptureRefused",
    "CaptureSession",
    "Hop",
    "PromotionRefused",
    "Provenance",
    "Recording",
    "RecordingInvalid",
    "ReplayMiss",
    "ReplayTransport",
    "capture_calls",
    "capture_lane",
    "capture_lane_refusal",
    "credential_hits",
    "install_replay",
    "key_named_flag",
    "key_named_hits",
    "load_recordings",
    "never_fixture_hits",
    "parse_recording",
    "promote",
    "redact_origin",
    "utc_stamp",
]
