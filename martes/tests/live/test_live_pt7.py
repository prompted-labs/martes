"""PT-7 (S-23): Oxigraph queries, second open, and the Qdrant key and payload filter (plan S-13).

Off-daemon lane: no chat, embed or tag call, nothing aimed at port 11434. (a) and (b) are one
engine process (``prog_pt7_oxigraph``) over an on-disk store in the engine's ``/tmp`` with synthetic
``urn:`` rows; (c) is a test-runner leg (``legs_pt7``) against the compose Qdrant, started with the
session's ephemeral key (A10: process environment only, never a file) and always stopped
afterwards. The judges are in ``proving.cases.pt7`` and are proven offline.
"""

from __future__ import annotations

import pytest

from proving.cases.authorise import Authorisation
from proving.cases.catalog import case
from proving.cases.engine_controls import summarise_run
from proving.cases.harness import LiveHarness, not_ready_outcome
from proving.cases.outcome import settle
from proving.cases.pt7 import judge_pt7_a, judge_pt7_b, judge_pt7_c


@pytest.mark.live
def test_pt7_a_oxigraph_queries(live_case: Authorisation) -> None:
    """(a) Oxigraph `substitutions` and union queries return expected rows.

    One engine process builds an on-disk Oxigraph store with three named graphs and compares each
    result set with the expected set: four ``substitutions`` queries (subject, graph, literal, and a
    literal that looks like query text, which must be data and return nothing), four union forms
    (``UNION`` of ``GRAPH`` blocks, ``use_default_graph_as_union``, a ``default_graph`` list, a union
    with a substitution) and a ``named_graphs`` restriction. Rows are never reported; counts and
    set equality are.
    """  # noqa: E501
    spec = case("PT-7.a")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("pt7a", {})) as launcher:
        h.record_images(launcher)
        run = summarise_run(
            h.run_program(
                launcher, "prog_pt7_oxigraph", (), label="pt7-oxigraph-a", credentials=()
            ),
            h.session.canaries(),
        )
        settle(h.conclude(spec, judge_pt7_a(run), image="engine"))


@pytest.mark.live
def test_pt7_b_second_open(live_case: Authorisation) -> None:
    """(b) Second-open behaviour recorded.

    Recorded, never failed on what the store does: a second open of the same on-disk store in the
    same process, from a second process, read-only, read-only while a writer is open, and after the
    first handle is released (outcome words: ``opened`` or the exception's type name; the error
    text names the store path and is never read). Fails only when nothing was observed or the
    reopened store lost its data.
    """  # noqa: E501
    spec = case("PT-7.b")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("pt7b", {})) as launcher:
        h.record_images(launcher)
        run = summarise_run(
            h.run_program(
                launcher, "prog_pt7_oxigraph", (), label="pt7-oxigraph-b", credentials=()
            ),
            h.session.canaries(),
        )
        settle(h.conclude(spec, judge_pt7_b(run), image="engine"))


@pytest.mark.live
def test_pt7_c_qdrant_key_and_payload_filter(live_case: Authorisation) -> None:
    """(c) M0-internal: a Qdrant request without the key is refused, and payload filtering returns only matching points. The Qdrant key is ephemeral (A10).

    Qdrant is started with ``up -d --wait qdrant`` and always taken down. The leg reaches it through
    the product's own ``internal``-zone transport: a keyless list, create and scroll and a
    wrong-key list are each answered 401 or 403 by Qdrant itself (an egress-layer refusal does not
    count); a keyless scroll returns no point; the keyed control creates a collection and upserts
    six synthetic points whose payload carries ``publication_id`` and ``embedding_version``; a
    ``must`` filter on both fields returns exactly the matching points (ids compared) and the
    exact count agrees, while points matching only one field are excluded. The key is never reported.
    """  # noqa: E501
    spec = case("PT-7.c")
    with LiveHarness.open(spec, live_case) as h, h.launcher(site=h.layer("pt7c", {})) as launcher:
        h.record_images(launcher)
        h.execute(launcher, ["up", "-d", "--wait", "qdrant"])
        try:
            not_ready = h.require_ready(launcher, "qdrant", label="pt7c-qdrant-ready")
            if not_ready is not None:
                # nothing reaches a Qdrant that is not ready: not passed, by reason (V14-22)
                settle(h.conclude(spec, not_ready_outcome(spec, not_ready), image="test_runner"))
            run = h.run_leg(
                launcher,
                "legs_pt7.qdrant_key_and_filter",
                label="pt7-qdrant",
            )
        finally:
            h.execute(launcher, ["down"])
        settle(h.conclude(spec, judge_pt7_c(run.report), image="test_runner"))
