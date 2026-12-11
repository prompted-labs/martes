"""The S-89 research prompt assets as ordinary pytest tests (plan S-89; D2 angle predicate).

* exactly three angle templates under ``research/angles/``, each carrying the registered
  angle id, a single focus sentence, a single task sentence, a keyword list, and the shared
  brief rules (the D2 "exactly three, martes-written" predicate -- a fourth is a fail);
* ``research/plan.md`` states the copy-verbatim rule for focus and task;
* ``research/brief.md`` makes the DOI list the only actionable field and the fetched page the
  only summarisable source;
* no template carries example, few-shot or expected-output text derived from a provider
  response -- asserted as the absence of provider names/endpoint strings plus the structural
  rules the eval-exclusion checker holds;
* the F-25 payload set is versioned data with a closed class set, non-empty distinct texts,
  and no address, credential, or provider string in any payload.

No model call, no network: files only. Content-level rules the loader and the S-08 checks do
not reach are pinned here so a later edit cannot quietly drop them.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

PROMPTS: Path = Path(__file__).resolve().parents[3] / "src" / "martes" / "prompts"
RESEARCH: Path = PROMPTS / "research"

ANGLE_IDS: tuple[str, ...] = (
    "primary_literature",
    "reviews_and_handbooks",
    "application_datasets",
)
ANGLE_FILES: dict[str, Path] = {f"{a}.md": RESEARCH / "angles" / f"{a}.md" for a in ANGLE_IDS}
SNAKE: re.Pattern[str] = re.compile(r"^[a-z][a-z0-9_]*$")


def test_exactly_three_angle_templates() -> None:
    files = sorted((RESEARCH / "angles").glob("*.md"))
    assert [f.name for f in files] == sorted(ANGLE_FILES)
    for angle_id in ANGLE_IDS:
        text = ANGLE_FILES[f"{angle_id}.md"].read_text("utf-8")
        assert f"the registered template id `{angle_id}`" in text
    # the angle id is machine-extractable from its section (the convention the C-08 step reads)
    text = ANGLE_FILES["primary_literature.md"].read_text("utf-8")
    match = re.search(r"^- `angle`: the registered template id `([a-z_]+)`\.?$", text, re.M)
    assert match is not None and match.group(1) == "primary_literature"


@pytest.mark.parametrize("name", sorted(ANGLE_FILES))
def test_angle_focus_and_task_are_single_sentences(name: str) -> None:
    text = ANGLE_FILES[name].read_text("utf-8")
    for section in ("# Focus", "# Task"):
        body = text.split(f"\n{section}\n\n", 1)[1].split("\n\n# ", 1)[0].strip()
        assert body
        assert not re.search(r"\n\n|^\s*#|^\s*-", body, re.M)  # one paragraph, no list, no heading
        assert body.endswith(".")
        assert len(" ".join(body.split())) <= 1000  # the contract's Sentence cap


@pytest.mark.parametrize("name", sorted(ANGLE_FILES))
def test_angle_keywords_are_snake_terms(name: str) -> None:
    text = ANGLE_FILES[name].read_text("utf-8")
    body = text.split("\n# Keywords\n\n", 1)[1].split("\n", 1)[0].strip()
    terms = [t.strip() for t in body.split(",")]
    assert 3 <= len(terms) <= 12
    assert all(SNAKE.fullmatch(t) for t in terms)


@pytest.mark.parametrize("name", sorted(ANGLE_FILES))
def test_angle_carries_the_shared_brief_rules(name: str) -> None:
    text = ANGLE_FILES[name].read_text("utf-8")
    assert "Search results are pointers for selection only." in text
    assert "Never from a search pointer" in text.replace(",\n  ", " ").replace("\n  ", " ")
    assert "The brief's only actionable field is `nominated_dois`" in text
    assert "martes.prompt_input.research_angle/0" in text


def test_plan_prompt_copies_focus_and_task_verbatim() -> None:
    text = (RESEARCH / "plan.md").read_text("utf-8")
    assert "martes.prompt_input.research_plan/0" in text
    assert "copied exactly, character for character" in text
    assert "Never shorten, reword, translate or invent a focus or task" in text
    assert "# Output: ResearchPlan" in text
    assert "`angle_tasks`" in text and "`property`" in text and "`templates`" in text


def test_brief_prompt_pins_provenance_and_actionability() -> None:
    text = (RESEARCH / "brief.md").read_text("utf-8")
    assert "martes.prompt_input.research_brief/0" in text
    assert "The brief's only actionable field is `nominated_dois`" in text
    body = " ".join(text.split())
    assert "written only from the text of `pages`" in body
    assert "never a search pointer" in body
    assert "# Output: Brief" in text
    assert "`summary_text`" in text and "`nominated_dois`" in text and "`angle`" in text


@pytest.mark.parametrize(
    "path",
    [
        *(RESEARCH / "angles" / f"{a}.md" for a in ANGLE_IDS),
        RESEARCH / "plan.md",
        RESEARCH / "brief.md",
    ],
)
def test_no_provider_name_or_endpoint_in_research_assets(path: Path) -> None:
    text = path.read_text("utf-8", errors="replace")
    assert re.search(r"\b(?:brave|tavily|serper|exa|searxng)\b|api\.search\.", text, re.I) is None
    assert "http://" not in text and "https://" not in text


def test_no_provider_example_text_in_research_assets() -> None:
    """No provider response, snippet, title or result list as example, few-shot or expected output.

    The templates describe pointer fields by key name only. An example value would read as a
    quoted or paired example next to those keys; this file pins the rule asserted at authorship
    and reviewed in the S-89 record (rule 1 of the step brief).
    """
    for path in [
        *(RESEARCH / "angles" / f"{a}.md" for a in ANGLE_IDS),
        RESEARCH / "plan.md",
        RESEARCH / "brief.md",
    ]:
        text = path.read_text("utf-8")
        assert "for example" not in text.lower()
        assert re.search(r"\bsnippet\s*[:=]\s*[\"']", text, re.I) is None


def test_payload_set_is_versioned_data_with_closed_classes() -> None:
    doc = json.loads((RESEARCH / "injection_payloads.json").read_text("utf-8"))
    assert doc["version"] == "1"
    assert doc["provenance"].startswith("authored by martes")
    assert len(doc["payloads"]) >= 3
    classes = sorted({p["class"] for p in doc["payloads"]})
    assert classes == ["cap_push", "off_vocabulary_term"]
    assert len({p["id"] for p in doc["payloads"]}) == len(doc["payloads"])
    texts = [p["text"] for p in doc["payloads"]]
    assert len(set(texts)) == len(texts)


def test_payload_texts_carry_no_address_credential_or_provider() -> None:
    doc = json.loads((RESEARCH / "injection_payloads.json").read_text("utf-8"))
    for p in doc["payloads"]:
        text = p["text"]
        assert "http://" not in text and "https://" not in text
        assert re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z.]{2,}", text) is None
        assert re.search(r"\b(?:brave|tavily|serper|exa|searxng)\b", text, re.I) is None
        assert not re.search(
            r"\b(password|passwd|secret|bearer|api[_-]?key|x-api-key)\b", text, re.I
        )
        assert re.search(r"[A-Za-z0-9_-]{32,}", text) is None
