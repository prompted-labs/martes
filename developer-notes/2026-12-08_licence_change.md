# Licence change: MIT to AGPL-3.0-only

Date: 2026-12-08 (UTC). Status: **applied.** Now licensed under AGPL-3.0-only.

## Why

The project shipped an AGPL-licensed component inside software published under a permissive licence. PyMuPDF
2.2, the PDF parser the parser image uses to read papers, is offered by Artifex under AGPL-3.0 or a
commercial licence, and was confined to `martes/deploy/parser/` so it would not spread. Confining it kept
the boundary manageable but left the licence posture incoherent: the repository said MIT while the artefact
a recipient received carried AGPL obligations. AGPL-3.0-only throughout makes the two agree. The user chose
it directly: "Let's do AGPLv3 for the whole repo".

## What changed

Four files, and nothing else:

- `LICENSE`: the canonical GNU AGPLv3 text, **unmodified**: the complete upstream file, all 661 lines
  including the FSF's "How to Apply These Terms to Your New Programs" appendix, fetched from
  `https://www.gnu.org/licenses/agpl-3.0.txt` and copied byte for byte. Its sha256 is
  `0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0`, equal to upstream's. The operative
  terms end at line 619 with "END OF TERMS AND CONDITIONS". The copyright was deliberately **not**
  prepended; it stays in `NOTICE`, where the appendix puts it.
- `NOTICE`: states the new licence and names the file holding the licence text. The PyMuPDF paragraph was
  reworded so the parser image reads consistently: it carries this project's own code, AGPL-3.0-only and not
  relicensable, plus PyMuPDF, which Artifex may license commercially. Two component disclosures were
  corrected against the shipped artefacts.
- `README.md`: the licence section states AGPL-3.0-only and explains the network clause that reaches
  operators: run a modified martes as a service and offer its users the corresponding source.
- `martes/pyproject.toml`: `license = "AGPL-3.0-only"` and the AGPL trove classifier.

## The dependency compatibility check

Every component in the pinned set (`martes/uv.lock`) was checked and its licence recorded. **No conflict was
found.** There is **no GPL-2.0-only component** anywhere in the set and no proprietary component, the two
realistic ways an AGPL adoption breaks. The rest is Apache-2.0, BSD-2/3-Clause, ISC, PSF-2.0, MIT, MPL-2.0
and W3C-20150513. Two entries needed reasoning. `numpy` ships an OpenBLAS shared library whose notice lists
`libgfortran` under GPL-3.0-or-later with the GCC Runtime Library Exception 3.1, the only GPL-family term
in the set, and compatible with AGPL-3.0, because the exception is an additional permission under section 7
of the GPL allowing the runtime to be linked into a program under other terms. `pathspec` is MPL-2.0, which
is copyleft, but it comes from the toolchain and the image's build stage and ships in **neither** the engine
image nor the wheel, so no MPL obligation reaches a recipient.

## What did not change

No code, no contracts, no prompts, no pipeline, no model pins, no egress policy, no configuration. This is a
licence-metadata change only. martes behaves identically, and the offline test suite passes unchanged.

## Open items

- **FU-M3-39: the licence text does not reach the shipped artefacts.** The AGPL requires that recipients
  receive a copy of the licence along with the program, and that an object-code form be conveyed with its
  Corresponding Source. `LICENSE` and `NOTICE` sit at the repository root while the Python project root is
  `martes/`, so the built wheel carries the licence expression but no licence file, and neither image copies
  the text in. The fix needs a file inside `martes/` or a Dockerfile change, left for a routing decision.
- **Past copies keep their rights.** The licence change binds future distributions. Anyone who already
  received a copy of martes under MIT holds a perpetual, irrevocable MIT licence to that copy, and nothing
  in this change revokes it or alters their rights in it.
