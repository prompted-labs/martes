"""The one ``visuals.json`` loader and the page identity (S70; F63, F80).

The loader is exercised against a **real** content store over a temporary data directory, so the
page renders truly read the crop bytes the document names rather than a mock's. Each test states
the input that would make its claim false: a second triple colliding (F63), a page render whose
bytes are not the named crop, a non-``scanned_page`` page becoming a render, the largest block not
chosen, a document entry with no crop resolving anyway, and a crop the document does not name being
reachable.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from martes.contracts._base import ContractInvalid
from martes.contracts.parse import Parse, ParsedPage
from martes.evidence.cas import CAS_KINDS, ContentStore
from martes.markdown import visuals
from martes.markdown.transcription import PageRender, pages_needing_transcription
from martes.markdown.visuals import (
    TRANSCRIPTION_INPUT,
    load_visuals,
    page_id_for,
    transcription_input,
)
from martes.parse import worker
from martes.state.datadir import prepare_data_directory

PUBLICATION = "pub_" + "a" * 32
BODY_BOX = (10.0, 20.0, 110.0, 32.0)
# The larger of two blocks on the transcribed page; its area, 470x240, beats the smaller's.
LARGE_BOX = (60.0, 150.0, 530.0, 390.0)
SMALL_BOX = (60.0, 400.0, 200.0, 500.0)
FIGURE_BOX = (72.0, 90.0, 300.0, 300.0)


def _store(tmp_path: Path) -> ContentStore:
    return ContentStore(prepare_data_directory(tmp_path / "data"))


def _stage_docstring(method: str) -> str:
    """The docstring of one ``MarkdownPipeline`` method, imported here to keep this file's imports
    to the loader under test."""
    from martes.markdown.stage import MarkdownPipeline

    return getattr(MarkdownPipeline, method).__doc__ or ""


def _crop(store: ContentStore, seed: str) -> tuple[str, bytes]:
    """Put one deterministic crop blob and return its digest and the bytes."""
    blob = f"crop-png-bytes:{seed}".encode()
    digest = store.put(blob, kind="crop", tainted=False)
    assert digest == hashlib.sha256(blob).hexdigest()
    return digest, blob


def _document(figures: list[dict[str, Any]]) -> bytes:
    return json.dumps({"schema": "martes.visuals/1", "figures": figures}).encode("utf-8")


def _region(**overrides: Any) -> dict[str, Any]:
    region: dict[str, Any] = {
        "page": 12,
        "bbox": list(LARGE_BOX),
        "image_sha256": "1" * 64,
        "pixel_width": 940,
        "pixel_height": 480,
        "dpi": 150,
    }
    region.update(overrides)
    return region


def _sidecar(page_count: int, scanned: tuple[int, ...], sparse: tuple[int, ...] = ()) -> Parse:
    """A sidecar whose ``scanned`` pages carry ``scanned_page``, ``sparse`` pages ``sparse_text``.

    A ``sparse`` page is ``scanned`` class with the *other* parser reason code — the control that
    proves the selector is the reason code, not the page class.
    """
    spans = [
        worker.Span(page=page, bbox=BODY_BOX, origin="text", text=f"Body sentence {page}.")
        for page in range(1, page_count + 1)
    ]
    body, offsets = worker.assemble_markdown(page_count, spans)
    return worker.build_sidecar(
        publication_id=PUBLICATION,
        pdf_sha256="b" * 64,
        pages=[
            ParsedPage.model_validate(
                {
                    "page": page,
                    "class": "scanned" if page in scanned or page in sparse else "digital",
                    "reason_code": (
                        "scanned_page"
                        if page in scanned
                        else "sparse_text"
                        if page in sparse
                        else None
                    ),
                }
            )
            for page in range(1, page_count + 1)
        ],
        spans=spans,
        markdown=body,
        page_offsets=offsets,
        title="A title",
        abstract="An abstract.",
    )


def test_page_id_is_distinct_per_triple_and_pinned_across_processes() -> None:
    base = page_id_for(PUBLICATION, 12, "1" * 64)
    # A different image, a different page and a different publication are three different ids.
    assert (
        len(
            {
                base,
                page_id_for(PUBLICATION, 12, "2" * 64),
                page_id_for(PUBLICATION, 13, "1" * 64),
                page_id_for("pub_" + "c" * 32, 12, "1" * 64),
            }
        )
        == 4
    )
    # The value is the derivation's, not the process's: a literal, so a salted or address-based
    # id reddens here even though it recomputes to itself inside one interpreter.
    assert base == "pg_f5e12754455a132ebfe107efe7b40ce1"
    assert base == page_id_for(PUBLICATION, 12, "1" * 64)


def test_a_scanned_page_becomes_a_render_of_the_named_crop(tmp_path: Path) -> None:
    store = _store(tmp_path)
    big_sha, big_blob = _crop(store, "page-12-large")
    figure_sha, _ = _crop(store, "page-11-figure")
    raw = _document(
        [
            _region(page=12, bbox=list(LARGE_BOX), image_sha256=big_sha, dpi=150),
            _region(page=11, bbox=list(FIGURE_BOX), image_sha256=figure_sha, dpi=150),
        ]
    )
    sidecar = _sidecar(page_count=12, scanned=(12,))

    loaded = load_visuals(
        raw, store, PUBLICATION, transcription_pages=pages_needing_transcription(sidecar)
    )

    assert len(loaded.renders) == 1
    render = loaded.renders[0]
    assert (render.page, render.bbox, render.image) == (12, LARGE_BOX, big_blob)
    assert render.page_id == page_id_for(PUBLICATION, 12, big_sha)
    # Every entry is a figure, whatever its page class; the figure carries the parser's dpi.
    assert {(figure.page, figure.dpi) for figure in loaded.figures} == {(11, 150), (12, 150)}
    assert {figure.image_sha256 for figure in loaded.figures} == {big_sha, figure_sha}


def test_only_a_scanned_page_becomes_a_render(tmp_path: Path) -> None:
    store = _store(tmp_path)
    figure_sha, _ = _crop(store, "page-11-figure")
    raw = _document([_region(page=11, bbox=list(FIGURE_BOX), image_sha256=figure_sha)])
    # Page 11 is ``scanned`` class with ``sparse_text``: a figure, but never a render.
    sidecar = _sidecar(page_count=11, scanned=(), sparse=(11,))

    loaded = load_visuals(
        raw, store, PUBLICATION, transcription_pages=pages_needing_transcription(sidecar)
    )

    assert loaded.renders == ()
    assert len(loaded.figures) == 1


def test_the_largest_block_on_a_scanned_page_is_its_render(tmp_path: Path) -> None:
    store = _store(tmp_path)
    large_sha, _ = _crop(store, "page-12-large")
    small_sha, _ = _crop(store, "page-12-small")
    raw = _document(
        [
            _region(page=12, bbox=list(SMALL_BOX), image_sha256=small_sha),
            _region(page=12, bbox=list(LARGE_BOX), image_sha256=large_sha),
        ]
    )
    sidecar = _sidecar(page_count=12, scanned=(12,))

    loaded = load_visuals(
        raw, store, PUBLICATION, transcription_pages=pages_needing_transcription(sidecar)
    )

    assert len(loaded.renders) == 1
    assert loaded.renders[0].bbox == LARGE_BOX
    assert len(loaded.figures) == 2


def test_an_entry_naming_a_crop_the_store_lacks_refuses(tmp_path: Path) -> None:
    store = _store(tmp_path)
    _crop(store, "the-only-blob")
    raw = _document([_region(page=12, image_sha256="f" * 64)])
    sidecar = _sidecar(page_count=12, scanned=(12,))

    with pytest.raises(KeyError):
        load_visuals(
            raw, store, PUBLICATION, transcription_pages=pages_needing_transcription(sidecar)
        )


def test_an_unscanned_entry_naming_a_crop_the_store_lacks_refuses(tmp_path: Path) -> None:
    # The presence check is not limited to render entries: any entry must name a stored crop.
    store = _store(tmp_path)
    raw = _document([_region(page=11, bbox=list(FIGURE_BOX), image_sha256="f" * 64)])
    sidecar = _sidecar(page_count=11, scanned=())

    with pytest.raises(KeyError):
        load_visuals(
            raw, store, PUBLICATION, transcription_pages=pages_needing_transcription(sidecar)
        )


def test_a_crop_the_document_does_not_name_is_never_reached(tmp_path: Path) -> None:
    store = _store(tmp_path)
    named_sha, _ = _crop(store, "named")
    unnamed_sha, _ = _crop(store, "unnamed")
    raw = _document([_region(page=12, image_sha256=named_sha)])
    sidecar = _sidecar(page_count=12, scanned=(12,))

    loaded = load_visuals(
        raw, store, PUBLICATION, transcription_pages=pages_needing_transcription(sidecar)
    )

    assert {figure.image_sha256 for figure in loaded.figures} == {named_sha}
    assert unnamed_sha not in {figure.image_sha256 for figure in loaded.figures}
    assert loaded.renders[0].page_id == page_id_for(PUBLICATION, 12, named_sha)


def test_a_malformed_document_refuses_through_the_one_closed_parse(tmp_path: Path) -> None:
    store = _store(tmp_path)
    with pytest.raises(ContractInvalid):
        load_visuals(b'{"schema": "martes.visuals/1"}', store, PUBLICATION, transcription_pages=())


def test_the_loader_calls_the_one_closed_parse_and_defines_no_second() -> None:
    source = Path(visuals.__file__).read_text(encoding="utf-8")
    # One call, and no second parser of any kind in the module: the closed parse is the contract's.
    assert source.count("parse_visuals(") == 1
    assert "from_untrusted" not in source
    assert "class Visuals" not in source


def test_the_loader_reads_no_llm_module() -> None:
    source = Path(visuals.__file__).read_text(encoding="utf-8")
    assert "martes.llm" not in source


def test_transcription_input_is_the_one_canonical_document() -> None:
    page_id = "pg_" + "a" * 32
    assert transcription_input(page_id, 12) == (
        '{"input":"martes.prompt_input.transcription/0",'
        '"page_id":"pg_' + "a" * 32 + '","page_number":12}'
    )
    assert TRANSCRIPTION_INPUT == "martes.prompt_input.transcription/0"
    with pytest.raises(ValueError):
        transcription_input("paper-p01", 12)
    with pytest.raises(ValueError):
        transcription_input(page_id, 0)


def test_neither_docstring_calls_the_render_box_the_pages_box() -> None:
    render_doc = PageRender.__doc__ or ""
    assemble_doc = _stage_docstring("assemble")
    assert "page's box" not in render_doc
    assert "region the transcription came from" in render_doc
    assert "page's box" not in assemble_doc
    assert "region the transcription came from" in assemble_doc


def test_the_commit_docstring_names_the_ten_kinds_and_keeps_parse() -> None:
    commit_doc = _stage_docstring("commit")
    assert "no ``parse`` kind" not in commit_doc
    assert set(CAS_KINDS) == {
        "pdf",
        "render",
        "crop",
        "markdown",
        "llm_text",
        "parse",
        "visuals",
        "jsonld",
        "shacl",
        "paper_vocabulary",
    }
    for kind in CAS_KINDS:
        assert f'"{kind}"' in commit_doc
