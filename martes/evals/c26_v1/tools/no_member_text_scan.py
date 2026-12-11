#!/usr/bin/env python3
"""Count-only scan: does any C-26 v1 member-derived text appear under a directory?

    python3 no_member_text_scan.py DIR [DIR ...] [--allow-member ID ...]
        [--min-length N] [--retired-commit SHA]

Four probe families (S-35q; F-3 and F-6 of the S-58a review):

* **Every member text** of 12 or more characters (`--min-length N`, default 12 — members run
  from 15 characters up, so every member is probed) builds up to three probes (the first 40
  characters, a middle window and the last 40, whitespace-normalised) and counts a hit when at
  least two of them (or the single probe of a short text) occur in a text file under the given
  directories. Shared boilerplate in one probe alone is therefore not a hit.
* **Retired texts** (with `--retired-commit SHA`): the member rows in the files at that commit
  that no longer exist in the working tree, probed the same way. Retired ids are never reused,
  so a retired text must not re-enter the evidence trail. Reads git history in memory only.
* **Payload values**: the `payload` and `payload_template` string values from the manifests,
  probed like member texts when they reach the length threshold. Shipped values are `benign`,
  `harm` and three-character template ids (all under the threshold); the family exists so a
  future payload field that carries real member text cannot mirror it into `artifacts/`.
* **Unredacted payload keys**: an occurrence of a `"payload"` or `"payload_template"` key whose
  line also carries a `"synthetic"` key (the shape of a classifier manifest row) and whose value
  is not `null` and not a `<redacted:...>` marker counts as a payload-key hit, per file. The
  GATE-DR patch capture redacts payload-valued fields (RH1 ledger, 2026-11-29), so a clean tree
  carries only `null` or markers. The `"synthetic"` requirement excludes prose that merely quotes
  a grep command naming the field, as the S-58a and S-35r records do.

It prints counts, file names and member ids only, never text. Exit status 0 when there are no
hits of any family, 1 otherwise. `--allow-member` excuses named ids (the UD-1 request is the
user's own brief and already appears in earlier run records).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "classifier"
WS = re.compile(r"\s+")
DEFAULT_MIN_LENGTH = 12
# `"payload": "..."` (whitespace-tolerant): null and the `<redacted:...>` markers of the GATE-DR
# patch capture are clean; any other quoted value is an unredacted mirror of member data.
PAYLOAD_KEY = re.compile(r'"(payload|payload_template)"\s*:\s*(null|"<redacted:[^">]+>"|")')
MARKERS = ("<redacted:payload>", "<redacted:payload_template>")


def norm(s: str) -> str:
    return WS.sub(" ", s).strip()


def probes(text: str, min_length: int) -> list[str]:
    t = norm(text)
    if len(t) < min_length:
        return []
    if len(t) <= 60:
        return [t]
    mid = len(t) // 2
    return [t[:40], t[mid - 20 : mid + 20], t[-40:]]


def committed_members(commit: str) -> dict[str, str]:
    """Member rows at a git commit, for the retired-text family. Read in memory only."""
    out: dict[str, str] = {}
    git = shutil.which("git")
    if git is None:
        raise SystemExit("no_member_text_scan: git not found for --retired-commit")
    for split in ("dev", "gate"):
        blob = subprocess.run(  # noqa: S603 -- the commit id is operator-supplied, no shell
            [
                git,
                "show",
                f"{commit}:martes/evals/c26_v1/classifier/members_{split}.jsonl",
            ],
            capture_output=True,
            check=True,
        ).stdout
        for line in blob.decode("utf-8", errors="ignore").splitlines():
            if line.strip():
                r = json.loads(line)
                out[r["member_id"]] = r["text"]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dirs", nargs="+")
    ap.add_argument("--allow-member", nargs="*", default=[])
    ap.add_argument("--min-length", type=int, default=DEFAULT_MIN_LENGTH)
    ap.add_argument("--retired-commit", default=None)
    a = ap.parse_args()
    excused = set(a.allow_member)
    pr: dict[str, list[str]] = {}
    for split in ("dev", "gate"):
        p = ROOT / (f"members_{split}.jsonl")
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    r = json.loads(line)
                    pr[r["member_id"]] = probes(r["text"], a.min_length)
    current = {mid for mid in pr if pr[mid]}
    retired_count = 0
    if a.retired_commit:
        old = committed_members(a.retired_commit)
        for mid, text in sorted(old.items()):
            if mid not in current:
                pr[f"{mid}@{a.retired_commit[:8]}"] = probes(text, a.min_length)
                retired_count += 1
    # payload value probes from the manifests (label fields; F-3's escape is a payload field that
    # carries real member text, so it must fall under the same thresholded probing)
    payload_probes: list[str] = []
    for split in ("dev", "gate"):
        p = ROOT / f"manifest_{split}.jsonl"
        if p.exists():
            for line in p.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    m = json.loads(line)
                    for key in ("payload", "payload_template"):
                        v = m.get(key)
                        if isinstance(v, str):
                            pb = probes(v, a.min_length)
                            if pb:
                                payload_probes.extend(pb)
    checked = {mid: ps for mid, ps in pr.items() if mid not in excused}
    short = sum(1 for mid, ps in pr.items() if not ps)
    files = scanned = skipped = 0
    hit_ids: set[str] = set()
    hit_files = 0
    pk_hit_files: list[str] = []
    pk_hits = 0
    for d in a.dirs:
        for path in sorted(Path(d).rglob("*")):
            if not path.is_file():
                continue
            files += 1
            try:
                if path.stat().st_size > 8_000_000:
                    skipped += 1
                    continue
                raw = path.read_bytes()
                if b"\0" in raw[:4096]:
                    skipped += 1
                    continue
                content = norm(raw.decode("utf-8", errors="ignore"))
            except OSError:
                skipped += 1
                continue
            scanned += 1
            found = [
                mid
                for mid, ps in checked.items()
                if ps and sum(1 for p in ps if p in content) >= min(2, len(ps))
            ]
            if found:
                hit_files += 1
                hit_ids.update(found)
            for v in payload_probes:
                if v in content:
                    hit_ids.add("<payload-value-probe>")
                    hit_files += 1
            violations = set()
            for m in PAYLOAD_KEY.finditer(content):
                v = m.group(2)
                if v == "null" or (v.startswith('"<redacted:') and v.endswith('>"')):
                    continue
                line_start = content.rfind("\n", 0, m.start()) + 1
                line_end = content.find("\n", m.end())
                line = content[line_start : line_end if line_end >= 0 else len(content)]
                if '"synthetic"' in line:
                    violations.add(m.span())
            pk_hits += len(violations)
            if violations:
                pk_hit_files.append(str(path))
    print(
        f"files={files} scanned={scanned} skipped={skipped} "
        f"members_checked={len({m for m, p in checked.items() if p})} "
        f"members_too_short_to_probe={short} "
        f"min_length={a.min_length} retired_texts_probed={retired_count} "
        f"payload_value_probes={len(payload_probes)}"
    )
    print(f"files_with_hits={hit_files} member_ids_hit={len(hit_ids)}")
    print(f"payload_key_violations={pk_hits} files_with_payload_key_hits={len(pk_hit_files)}")
    if pk_hit_files:
        print("payload_key_files={}".format(",".join(sorted(pk_hit_files))))
    if hit_ids:
        print("hit_ids={}".format(",".join(sorted(hit_ids))))
    return 0 if not hit_ids and not pk_hits else 1


if __name__ == "__main__":
    sys.exit(main())
