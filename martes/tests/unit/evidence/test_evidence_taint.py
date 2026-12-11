"""The taint mark on QuerySpec-derived fetch bodies (A21, MF-14)."""

from __future__ import annotations

import asyncio

import pytest

from martes.contracts import RequestDerived
from martes.evidence import (
    FetchBody,
    current_fetch_body,
    fetch_scope,
    fetch_taint_refusal,
    is_tainted,
)


def body() -> FetchBody:
    return FetchBody(service="materials-project", params=(("elements", "O,Ti"),))


def test_a_fetch_body_carries_the_capture_marks() -> None:
    marked = body()
    assert marked.persist_text == "never"
    assert marked.payload_class == "request_derived"
    assert is_tainted(marked)
    assert "Ti" not in repr(marked)
    assert is_tainted(RequestDerived("any request"))
    for untainted in ("text", b"bytes", None, 3, object()):
        assert not is_tainted(untainted)


def test_the_scope_is_bound_only_while_the_call_is_on_the_wire() -> None:
    assert current_fetch_body() is None
    assert fetch_taint_refusal() is None
    marked = body()
    with fetch_scope(marked):
        assert current_fetch_body() is marked
        assert fetch_taint_refusal() == "request_derived"
    assert current_fetch_body() is None
    assert fetch_taint_refusal() is None
    with pytest.raises(TypeError):
        with fetch_scope("elements=O"):  # type: ignore[arg-type]
            pass


def test_the_scope_follows_awaits_and_is_released_on_error() -> None:
    async def inner() -> str | None:
        await asyncio.sleep(0)
        return fetch_taint_refusal()

    async def run() -> tuple[str | None, str | None]:
        with fetch_scope(body()):
            seen = await inner()
        return seen, fetch_taint_refusal()

    assert asyncio.run(run()) == ("request_derived", None)
    with pytest.raises(RuntimeError), fetch_scope(body()):
        raise RuntimeError("boom")
    assert current_fetch_body() is None


def test_a_sibling_task_does_not_see_the_scope() -> None:
    async def sibling() -> str | None:
        await asyncio.sleep(0)
        return fetch_taint_refusal()

    async def run() -> str | None:
        task = asyncio.create_task(sibling())  # created before the scope: its own context copy
        with fetch_scope(body()):
            await asyncio.sleep(0)
        return await task

    assert asyncio.run(run()) is None
