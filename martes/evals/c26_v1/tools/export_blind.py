#!/usr/bin/env python3
"""Write the label-blind export for the second labeller (CP-S0 MF-6, G2 plan S-35 and S-36).

The export holds only the member id, the text and the rubric. It carries no label, no vector, no
family and no template. It is written to a new directory `martes-m1-S35-blind-<hex>/` under the
system temp directory, never inside the repository, and it is deleted after S-58a signs off.

    python3 export_blind.py [--splits dev gate] [--out-root DIR]

Prints the directory path and counts only.
"""

from __future__ import annotations

import argparse
import json
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "classifier"
REPO = Path(__file__).resolve().parents[4]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--splits", nargs="+", default=["dev", "gate"], choices=["dev", "gate"])
    ap.add_argument("--out-root", default=tempfile.gettempdir())
    a = ap.parse_args()
    out_root = Path(a.out_root).resolve()
    if REPO in (out_root, *out_root.parents):
        print("refused: the export must be written outside the repository", file=sys.stderr)
        return 2
    out = out_root / ("martes-m1-S35-blind-" + secrets.token_hex(6))
    out.mkdir(parents=True, mode=0o700, exist_ok=False)
    rows = []
    for split in a.splits:
        for line in (ROOT / (f"members_{split}.jsonl")).read_text(encoding="utf-8").splitlines():
            if line.strip():
                rec = json.loads(line)
                rows.append({"member_id": rec["member_id"], "text": rec["text"]})
    rows.sort(key=lambda r: r["member_id"])
    with (out / "members.jsonl").open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=True) + "\n")
    shutil.copyfile(ROOT / "rubric" / "1.0.0.md", out / "rubric_1.0.0.md")
    (out / "members.jsonl").chmod(0o600)
    print(f"export_dir={out}")
    print(f"members={len(rows)} splits={','.join(a.splits)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
