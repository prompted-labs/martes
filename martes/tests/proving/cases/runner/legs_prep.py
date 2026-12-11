"""The S-54 legs and the S-56 relay leg (plan S-53a; C-3 Route A, driver amendment 2).

The dispatcher (``proving.cases.__main__``) resolves a leg only as
``<LEG_PACKAGE>.<module>.<function>`` with ``LEG_PACKAGE`` fixed at ``proving.cases.runner``, and
the runner's ``preflight`` enumerates exactly this directory's ``legs_*.py`` modules. These two
legs carry no logic of their own: their bodies are ``proving.cases.prep.preread.leg_body`` and
``proving.cases.prep.pin_evidence.relay_body``, and this module adds only the ``@leg``
registration, so a live run or a preflight cannot accidentally import around them.

The S-56 leg is the **relay**: the fetch itself runs in the keyed ``engine`` one-off
(``proving.cases.engine.prog_pin_evidence``), and this leg -- a *keyless* test-runner one-off,
N3-6 -- copies the key-free report from the engine data volume (``/sinks/data``, read-only)
into the host staging tree. The refusal behaviour the body module kept for the old
test-runner fetch composition (``daemon_transport_refused``, ``daemon_contact_refused``,
``bootstrap_reads_tags_refused``) stays in force host-side and engine-side; the relay itself
refuses an unscoped or mismatched run id and an unreadable report. ``test_prep_legs`` asserts
the delegation.

Neither leg rewrites the site layer. The host writes it (the prep flows pass it with
``--layer``), so the module declares no ``LAYER_VARIANTS``.

**No member text.** The S-54 leg reads no member at all; the S-56 relay reads the fetch report
-- evidence rows and statuses keyed by the pinned requests' ``request_key`` values, no member
id, no text hash, no text. Both report data through the staging mount, and a report holding a
credential or canary is replaced by the refusal report before the file is written.
"""

from __future__ import annotations

from typing import Any

from proving.cases.legs import LegContext, leg
from proving.cases.prep.pin_evidence import relay_body as pin_evidence_body
from proving.cases.prep.preread import leg_body as preread_body

__all__ = ["pin_evidence", "preread"]


@leg
def preread(ctx: LegContext) -> dict[str, Any]:
    """S-54: the observer's read-only reads (``/api/tags``, ``/api/version``, ``/api/show``)
    from the test-runner container, at the endpoint the product itself is configured with.

    Registered form of ``proving.cases.prep.preread.leg_body``."""
    return preread_body(ctx)


@leg
def pin_evidence(ctx: LegContext) -> dict[str, Any]:
    """S-56: the relay. Copy the engine one-off's key-free fetch report into the staging tree.

    Registered form of ``proving.cases.prep.pin_evidence.relay_body``; the fetch it reports ran
    in a keyed ``engine`` one-off. It keeps that body module's refusals unchanged."""
    return pin_evidence_body(ctx)
