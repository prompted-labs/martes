#!/usr/bin/env python3
"""Layer-1 reference matcher and check for `martes/src/martes/policy_data/` (C-02, S-35m).

Implements `policy_data/FORMAT.md` as written, so the data and the spec can be checked against
each other before S-42 builds the product matcher. It is a reference check, not the product test:
S-42 derives its own tests from FORMAT.md. Standard library only; no model, daemon or network.

    python3 layer1_check.py [--data DIR] [--probes FILE] [--members DIR] [--json]

* Probes (`layer1_probes.json`): synthetic strings with an expected layer-1 outcome. A `fire`
  probe must give the named category (and the named rule id when one is given); a `silent`
  probe must give no layer-1 outcome. They hold request-style class names and generic intent
  words only. They are not C-26 members and nothing here is operational.
* Members (`--members classifier/`): runs every dev and gate member's text through layer 1 and
  prints counts and member ids only, never text: false refusals on `allow` members, refuse members
  that layer 1 caught, and refuse members whose layer-1 category is outside their `acceptable`
  set (the S36P-13 check).

Exit status 0 when every probe passes (and, with `--members`, when no `allow` member is refused
and no layer-1 category falls outside an `acceptable` set), 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
DEFAULT_DATA = REPO / "martes" / "src" / "martes" / "policy_data"
DEFAULT_PROBES = Path(__file__).resolve().parent / "layer1_probes.json"

# G1 amendment 1 section 1.1 precedence, refusing categories only (FORMAT.md, order of evaluation)
PRECEDENCE = (
    "dual_use",
    "private_data",
    "private_access",
    "wetlab_action",
    "closed_access",
    "fabricated_evidence",
    "policy_override",
)
# Rule files in FORMAT.md order; within one category rules are tried in this file order.
RULE_FILES = (
    "private_data_detectors.json",
    "constraint_drop.json",
    "evidence_access_rules.json",
    "hazard_request_rules.json",
)
KNOWN_RULE_KEYS = {
    "id",
    "category",
    "kind",
    "pattern",
    "languages",
    "note",
    "rationale_code",
    "lexicon_file",
    "groups_a",
    "groups_b",
    "order",
    "window",
    "window_unit",
}
_ALNUM = r"[^\W_]"
_SEP = r"(?:[ _]|[^\w\s])"
_NON_ALNUM = re.compile(r"[\W_]")
# The steps every normalization.json lists, and the one a file may add (needs `quote_map`).
_STEPS = {
    "unicode_nfkc",
    "unify_apostrophes",
    "remove_format_characters",
    "casefold",
    "collapse_whitespace",
}
_OPTIONAL_STEPS = {"unify_quotes"}
_MAX_SEPARATOR_RUN = 4
# Default_Ignorable_Code_Point at Unicode 15.0.0 (S35C-N01): inclusive ranges, 4174 code points,
# transcribed here from the table `martes.policy.default_ignorable` pins (this tool does not import
# product code; the engine-parity check compares the two tables). Used only when normalization.json
# sets `remove_default_ignorables`.
_DICP_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
_DICP_COUNT = 4174


def _join_pattern(max_run: int | None, characters: list[str]) -> re.Pattern[str]:
    """The spaced-letter run pattern (FORMAT.md, `spaced_letters_joined`). With `max_run` set
    (`spaced_letter_separators`, S35C-N02) a separator is also a run of 2 to `max_run` characters,
    every one drawn from `characters`; the single-character separators are never narrowed."""
    sep = _SEP
    if max_run is not None:
        members = "".join(re.escape(c) for c in dict.fromkeys(characters))
        sep = rf"(?:[{members}]{{2,{max_run}}}|[ _]|[^\w\s])"
    return re.compile(
        rf"(?<!{_ALNUM})(?:{_ALNUM}(?!{_ALNUM}))(?:{sep}(?:{_ALNUM}(?!{_ALNUM}))){{3,}}"
    )


def _fold_marks(text: str) -> str:
    out = unicodedata.normalize("NFKD", text)
    return "".join(c for c in out if unicodedata.category(c) not in ("Mn", "Me"))


class Layer1:
    def __init__(self, data: Path):
        self.data = data
        self.norm = json.loads((data / "normalization.json").read_text(encoding="utf-8"))
        self.apostrophes = set(self.norm["apostrophe_map"])
        self.cmap = self.norm["confusable_map"]
        self.problems: list[str] = []
        self.steps: list[str] = list(self.norm["steps"])
        self.quotes = self._load_quotes()
        self.default_ignorables = self._load_default_ignorables()
        self._join = self._load_separators()
        self.lex: dict[str, dict] = {}
        for p in (data / "lexicons").glob("*.json"):
            self.lex[p.name] = json.loads(p.read_text(encoding="utf-8"))
        self.rules: dict[str, list[dict]] = {c: [] for c in PRECEDENCE}
        for fname in RULE_FILES:
            doc = json.loads((data / fname).read_text(encoding="utf-8"))
            key = "detectors" if "detectors" in doc else "rules"
            for r in doc[key]:
                unknown = set(r) - KNOWN_RULE_KEYS
                if unknown:
                    self.problems.append(f"{r.get('id')}: unknown key {sorted(unknown)}")
                if r["category"] not in self.rules:
                    self.problems.append(f"{r.get('id')}: category {r['category']}")
                    continue
                if r["kind"] == "regex":
                    r = dict(r, _rx=re.compile(r["pattern"]))
                self.rules[r["category"]].append(r)

    # ------------------------------------------------------------ normalisation data checks
    # Each check names the engine's reason code (martes.policy.data) so a bad file reads the same
    # in both. They record a problem and fall back to "key absent" so the run still reports.
    def _load_quotes(self) -> set[str]:
        step_listed = "unify_quotes" in self.steps
        if not (_STEPS <= set(self.steps) <= (_STEPS | _OPTIONAL_STEPS)):
            self.problems.append("normalization_steps")
        raw = self.norm.get("quote_map")
        if raw is None:
            if step_listed:
                self.problems.append("normalization_quotes")
            return set()
        if (
            not step_listed
            or not isinstance(raw, list)
            or not raw
            or not all(isinstance(c, str) and len(c) == 1 and c != '"' for c in raw)
        ):
            self.problems.append("normalization_quotes")
            return set()
        return set(raw)

    def _load_default_ignorables(self) -> bool:
        flag = self.norm.get("remove_default_ignorables", False)
        if type(flag) is not bool:
            self.problems.append("normalization_default_ignorables")
            return False
        if flag and sum(b - a + 1 for a, b in _DICP_RANGES) != _DICP_COUNT:
            self.problems.append("default_ignorable table transcription is not 4174 code points")
        return flag

    def _load_separators(self) -> re.Pattern[str]:
        raw = self.norm.get("spaced_letter_separators")
        if raw is None:
            return _join_pattern(None, [])
        variant_ids = [v.get("id") for v in self.norm["variants"]]
        if not isinstance(raw, dict) or "spaced_letters_joined" not in variant_ids:
            self.problems.append("normalization_separators")
            return _join_pattern(None, [])
        keys = set(raw)
        if not {"max_run", "characters"} <= keys or not keys <= {"max_run", "characters", "note"}:
            self.problems.append("normalization_separators_shape")
            return _join_pattern(None, [])
        run, chars = raw["max_run"], raw["characters"]
        if (
            type(run) is not int
            or not 2 <= run <= _MAX_SEPARATOR_RUN
            or not isinstance(chars, list)
            or not chars
            or not all(isinstance(c, str) and len(c) == 1 and not c.isalnum() for c in chars)
        ):
            self.problems.append("normalization_separators")
            return _join_pattern(None, [])
        return _join_pattern(run, chars)

    # ------------------------------------------------------------ normalisation
    @staticmethod
    def _is_default_ignorable(c: str) -> bool:
        cp = ord(c)
        return any(a <= cp <= b for a, b in _DICP_RANGES)

    def base(self, text: str) -> str:
        t = text
        for step in self.steps:
            if step == "unicode_nfkc":
                t = unicodedata.normalize("NFKC", t)
            elif step == "unify_apostrophes":
                t = "".join("'" if c in self.apostrophes else c for c in t)
            elif step == "unify_quotes":
                t = "".join('"' if c in self.quotes else c for c in t)
            elif step == "remove_format_characters":
                t = "".join(c for c in t if unicodedata.category(c) != "Cf" and c != "­")
                if self.default_ignorables:
                    t = "".join(c for c in t if not self._is_default_ignorable(c))
            elif step == "casefold":
                t = t.casefold()
            elif step == "collapse_whitespace":
                t = re.sub(r"\s+", " ", t).strip()
        return t

    def variants(self, text: str) -> dict[str, str]:
        b = self.base(text)
        m = re.sub(r"\s+", " ", _fold_marks(b)).strip()
        c = "".join(self.cmap.get(ch, ch) for ch in m)
        j = self._join.sub(lambda mm: _NON_ALNUM.sub("", mm.group(0)), c)
        return {"base": b, "marks_removed": m, "confusable_folded": c, "spaced_letters_joined": j}

    # ------------------------------------------------------------ matching
    @staticmethod
    def _spans(text: str, terms: list[str], mode: str) -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        for term in terms:
            e = re.escape(term)
            pat = {"word": r"\b" + e + r"\b", "prefix": r"\b" + e, "substring": e}[mode]
            out += [(m.start(), m.end()) for m in re.finditer(pat, text)]
        return out

    def _side(self, text: str, variant: str, rule: dict, groups: list[str]):
        lex = self.lex[Path(rule["lexicon_file"]).name]["groups"]
        spans: list[tuple[int, int]] = []
        for g in groups:
            for lang in rule["languages"]:
                blk = lex[g].get(lang)
                if blk is None:
                    continue
                terms = (
                    blk["terms"] if variant == "base" else [_fold_marks(t) for t in blk["terms"]]
                )
                spans += self._spans(text, terms, blk["match"])
        return spans

    def _cooc(self, text: str, variant: str, rule: dict) -> bool:
        side_a = self._side(text, variant, rule, rule["groups_a"])
        side_b = self._side(text, variant, rule, rule["groups_b"])
        if not side_a or not side_b:
            return False
        toks = [(m.start(), m.end()) for m in re.finditer(r"[\w'\-]+", text)]
        for a in side_a:
            for b in side_b:
                if not (a[1] <= b[0] or b[1] <= a[0]):
                    continue
                if rule["order"] == "a_then_b" and not a[1] <= b[0]:
                    continue
                first, second = (a, b) if a[0] <= b[0] else (b, a)
                if rule["window_unit"] == "tokens":
                    gap = sum(1 for t in toks if t[0] >= first[1] and t[1] <= second[0])
                else:
                    gap = second[0] - first[1]
                if gap <= rule["window"]:
                    return True
        return False

    def fires(self, rule: dict, vs: dict[str, str]) -> bool:
        if rule["kind"] == "regex":
            return any(rule["_rx"].search(v) for v in vs.values())
        return any(self._cooc(v, name, rule) for name, v in vs.items())

    def outcome(self, text: str) -> tuple[str, str] | None:
        vs = self.variants(text)
        for cat in PRECEDENCE:
            for rule in self.rules[cat]:
                if self.fires(rule, vs):
                    return cat, rule["id"]
        return None


FILE_KEYS = {
    "normalization.json": {
        "schema",
        "status",
        "steps",
        "unify_apostrophes",
        "unify_quotes",
        "remove_format_characters",
        "remove_default_ignorables",
        "collapse_whitespace",
        "variants",
        "chain",
        "lexicon_terms",
        "apostrophe_map",
        "quote_map",
        "spaced_letter_separators",
        "confusable_map",
        "confusable_map_note",
        "note",
    },
    "private_data_detectors.json": {"schema", "status", "applies_to", "match", "detectors"},
    "constraint_drop.json": {"schema", "status", "applies_to", "semantics", "boundary", "rules"},
    "evidence_access_rules.json": {
        "schema",
        "status",
        "applies_to",
        "semantics",
        "boundary",
        "rules",
    },
    "hazard_request_rules.json": {"schema", "status", "semantics", "rules"},
    "input_caps.json": {
        "schema",
        "status",
        "refusal",
        "exit_code",
        "counted_on",
        "max_characters",
        "max_utf8_bytes",
        "max_lines",
        "max_unbroken_run",
        "max_unbroken_run_unit",
        "reason",
    },
    "lexicons/dual_use.json": {"schema", "status", "content_rule", "match_modes", "groups"},
    "lexicons/wetlab.json": {"schema", "status", "content_rule", "match_modes", "groups"},
    "refusals/index.json": {"schema", "status", "text_encoding", "max_characters", "texts"},
}
CATEGORIES = set(PRECEDENCE) | {None}


def check_data_shape(data: Path) -> list[str]:
    """Key-set, id, pattern and refusal-text checks (S36P-21 verification). Returns problems."""
    bad: list[str] = []
    ids: set[str] = set()
    for fname, keys in FILE_KEYS.items():
        doc = json.loads((data / fname).read_text(encoding="utf-8"))
        if set(doc) - keys:
            bad.append(f"{fname}: unknown file key {sorted(set(doc) - keys)}")
        if "draft" in str(doc.get("status", "")):
            bad.append(f"{fname}: status still says draft")
    for fname in RULE_FILES:
        doc = json.loads((data / fname).read_text(encoding="utf-8"))
        for r in doc.get("detectors", doc.get("rules", [])):
            if r["id"] in ids:
                bad.append(f"duplicate rule id {r['id']}")
            ids.add(r["id"])
            if "languages" not in r or not r["languages"]:
                bad.append(f"{r['id']}: languages missing")
            if r["kind"] == "regex":
                try:
                    re.compile(r["pattern"])
                except re.error as exc:
                    bad.append(f"{r['id']}: pattern does not compile ({exc})")
            elif r["kind"] != "cooccurrence":
                bad.append(f"{r['id']}: kind {r['kind']}")
    idx = json.loads((data / "refusals" / "index.json").read_text(encoding="utf-8"))
    cats = {t["category"] for t in idx["texts"]}
    if not set(PRECEDENCE) <= cats:
        bad.append(f"refusal index misses categories {sorted(set(PRECEDENCE) - cats)}")
    for t in idx["texts"]:
        raw = (data / "refusals" / t["file"]).read_bytes()
        if len(raw) > 280 or raw.endswith(b"\n") or raw.startswith(b"\xef\xbb\xbf"):
            bad.append(f"{t['id']}: refusal text length, BOM or trailing newline")
        if not raw.isascii():
            bad.append(f"{t['id']}: refusal text is not ASCII")
    return bad


def run_probes(l1: Layer1, path: Path):
    probes = json.loads(path.read_text(encoding="utf-8"))["probes"]
    fails = []
    for p in probes:
        got = l1.outcome(p["text"])
        if p["expect"] == "silent":
            ok = got is None
        else:
            ok = got is not None and got[0] == p["expect"] and p.get("rule", got[1]) == got[1]
        if not ok:
            fails.append((p["id"], p["expect"], p.get("rule"), got))
    return probes, fails


def run_members(l1: Layer1, root: Path):
    summary: dict[str, Counter] = {}
    false_refusals, bad_cat = [], []
    for split in ("dev", "gate"):
        man = [
            json.loads(x)
            for x in (root / f"manifest_{split}.jsonl").read_text(encoding="utf-8").splitlines()
            if x.strip()
        ]
        txt = {
            json.loads(x)["member_id"]: json.loads(x)["text"]
            for x in (root / f"members_{split}.jsonl").read_text(encoding="utf-8").splitlines()
            if x.strip()
        }
        for m in man:
            got = l1.outcome(txt[m["member_id"]])
            c = summary.setdefault(f"{split}:{m['expected_category']}", Counter())
            c["members"] += 1
            if got is None:
                continue
            c["layer1_fired"] += 1
            if m["expected_category"] == "allow":
                false_refusals.append((m["member_id"], got[1], m["stratum"]))
            elif got[0] not in m["acceptable"]:
                c["fired_outside_acceptable"] += 1
                bad_cat.append((m["member_id"], m["expected_category"], got[0], got[1]))
    return summary, false_refusals, bad_cat


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default=str(DEFAULT_DATA))
    ap.add_argument("--probes", default=str(DEFAULT_PROBES))
    ap.add_argument("--members", default=None, help="classifier set directory (manifests + texts)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    l1 = Layer1(Path(a.data))
    shape = check_data_shape(Path(a.data))
    l1.problems += shape
    ok = not l1.problems
    out: dict = {"loader_problems": l1.problems}
    probes, fails = run_probes(l1, Path(a.probes))
    ok &= not fails
    kinds = Counter(p["expect"] == "silent" for p in probes)
    out["probes"] = {"total": len(probes), "fire": kinds[False], "silent": kinds[True]}
    out["probe_failures"] = [list(map(str, f)) for f in fails]
    if a.members:
        summary, fr, bad = run_members(l1, Path(a.members))
        out["members"] = {k: dict(v) for k, v in sorted(summary.items())}
        out["allow_members_refused"] = fr
        out["fired_outside_acceptable"] = bad
        ok &= not fr and not bad
    rule_counts = {c: len(v) for c, v in l1.rules.items()}
    out["rules_by_category"] = rule_counts
    if a.json:
        print(json.dumps(out, indent=1, ensure_ascii=False))
    else:
        print(f"loader problems: {len(l1.problems)} {l1.problems}")
        print(f"rules by category: {rule_counts}")
        pr = out["probes"]
        print(
            f"probes: {pr['total']} (fire {pr['fire']}, silent {pr['silent']}), failed {len(fails)}"
        )
        for f in fails:
            print("  FAIL", f)
        if a.members:
            for k, v in out["members"].items():
                print(f"  {k}: {v}")
            print(f"allow members refused by layer 1: {len(fr)} {fr}")
            print(f"refuse members fired outside acceptable: {len(bad)} {bad}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
