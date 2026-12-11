"""The seed carries no DOI-shaped value (F58).

The seed is authored, not literature. A DOI-shaped string in it would let a downstream reader
mistake it for a citable record, and would poison the DOI hop the real-paper lane owns. This
test names the exact set it scans, scans each member (the PDF through its text layer and
metadata, because its bytes are compressed), and fails with the offending member and match.

The seed lives under ``artifacts/`` (git-ignored evidence). When that directory is absent the
scan has nothing to read, so the test skips with a reason rather than passing vacuously.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

# tests/unit/evidence/test_seed_doi_scan.py -> repo root is four parents up.
REPO_ROOT = Path(__file__).resolve().parents[4]
RUN_HOME = REPO_ROOT / "artifacts" / "runs" / "2026-12-05_martes-m3-paper-graph"
SEED_DIR = RUN_HOME / "evidence" / "seed"

# The pinned scan set: every file that can carry an authored value into the seed.
PINNED_SCAN_SET = (
    "make_seed_paper.py",
    "make_provenance.py",
    "seed_provenance.json",
    "martes_seed_paper.pdf",
)
# The retired admission probe. It is deleted by S60, not relocated.
RETIRED_PROBE = ("probe_admission.py", "probe_report.json")

DOI_SHAPED = re.compile(r"10\.\d{4,9}/\S+")


def _seed_dir() -> Path:
    if not SEED_DIR.is_dir():
        pytest.skip(f"seed evidence directory is absent: {SEED_DIR}")
    return SEED_DIR


def _pdf_text_values(path: Path) -> list[str]:
    """The PDF's text layer and metadata: the two places a value can hide in a binary."""
    pymupdf = pytest.importorskip("pymupdf")
    document = pymupdf.open(str(path))
    try:
        values = [page.get_text() for page in document]
        metadata = document.metadata or {}
        values.extend(str(value) for value in metadata.values())
    finally:
        document.close()
    return values


def test_no_doi_shaped_value_survives_in_the_pinned_scan_set() -> None:
    seed = _seed_dir()
    offenders: list[tuple[str, str]] = []
    for name in PINNED_SCAN_SET:
        path = seed / name
        assert path.is_file(), f"pinned scan set member is missing: {name}"
        values = (
            _pdf_text_values(path) if path.suffix == ".pdf" else [path.read_text(encoding="utf-8")]
        )
        for value in values:
            offenders.extend((name, match.group(0)) for match in DOI_SHAPED.finditer(value))
    assert offenders == [], f"DOI-shaped values survive in the seed: {offenders}"


def test_the_seed_probe_is_retired_not_relocated_and_no_placeholder_doi_key_remains() -> None:
    seed = _seed_dir()
    for name in RETIRED_PROBE:
        assert not (seed / name).exists(), f"retired probe file still present: {name}"
    relocated = [path for name in RETIRED_PROBE for path in RUN_HOME.rglob(name)]
    assert relocated == [], f"the retired probe was relocated to: {relocated}"
    report = json.loads((seed / "seed_provenance.json").read_text(encoding="utf-8"))
    assert "placeholder_doi" not in report
    assert DOI_SHAPED.search(json.dumps(report)) is None
