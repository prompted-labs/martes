"""S-05: the M3 observability substrate, instrumented.

The event set is closed (design B.1): a frozen set of base and lifecycle events
(``BASE_EVENTS``), the four registry members of the admission set, and one bounded computed
family (the egress line) admitted by a pinned rule. These tests pin the four groups the
design names:

* **the shipped-files set** -- ``obs/schema/__init__.py``'s "files shipped in this package"
  list is set-equal to the package's ``*.json`` files, in both directions;
* **the rotation entry and the README equality** -- every README rotation row equals its
  ``log_rotation.json`` entry, and the parser's entry is no longer deferred. The parser half
  is **deferred**: the README row is written by a later step, so the group is
  skip-gated on that row and is not claimed green here;
* **the event-union closure** -- the discovery passes over the source, the set equality, the
  admission rule, the egress rule (F1a, F1b, F2, F3, F4) and the two computed-name content
  pins (F5, F6);
* **the admin table and the ``M3-F-`` namespace** -- the admin guide's M3 section tabulates
  the registry's failure rows and nothing else. It is **deferred** for the same
  reason: the table is written by a later step, so the group is skip-gated on it.

Two numbers are pinned here and both are measurements of the tree as it stands, not claims
about it. The partition re-derives **13/7/6** at this checkpoint (the union of the three
discovery passes is 13 names, 7 of them registry-admitted and 6 registry-free); the later
telemetry call-site step widens it to 14/8/6, and the edit that step makes to this file is
the count and the union triplet and nothing else. The set arithmetic is the identity
**61−8 = 53 = 65−12**: 61 base events, 8 of them no literal scan can find, 53 literal names,
65 literal names found, 12 of them registry events.

The literal scan keeps a string literal only when it is an **event name** -- a string the
shipped ``martes.log/1`` schema admits as an event. That is a deliberate narrowing of the
scan, and it is load-bearing: the parser sidecar logs through the standard library with
``%``-format strings ("parse_job_ok pages=%d ..."), which are not event names and are not
``martes.log/1`` lines. If the parser sidecar is moved onto the C-23 logger, its names
become event names, the scan finds them, and the equality below fails until the frozen set
is edited -- which is the point of a frozen set.
"""

from __future__ import annotations

import ast
import re
from importlib.resources import files
from pathlib import Path
from typing import Any, cast

import pytest

import martes.obs.schema as schema_package
from martes.egress.rules import HTTP_METHODS
from martes.obs.counters import (
    event_addenda_events,
    m1_events,
    m2_events,
    m3_counters,
    m3_events,
    m3_failure_rows,
    m4_events,
)
from martes.obs.records import (
    _EGRESS_METHODS,
    BASE_EVENTS,
    NON_LITERAL_BASE,
    finalize,
    format_ts,
    is_admitted_event,
)
from martes.obs.schema import LOG_SCHEMA_NAME, parse_json_strict, validate_log_record

REPO_ROOT = Path(__file__).resolve().parents[5]
SOURCE_ROOT = Path(__file__).resolve().parents[4] / "src" / "martes"
SCHEMA_ROOT = SOURCE_ROOT / "obs" / "schema"

CREATED = 1_700_000_000.0

LOG_METHODS = frozenset(
    {"debug", "info", "warning", "error", "exception", "critical", "exception_event"}
)

# --- the discovery passes, and the partition they re-derive ------------------------------------

# The three discovery passes' expected results, each a frozen set (not a count): a pass that
# finds nothing fails, and a pass that finds a new name fails until the set is widened.
CONSTANTS_PASS_EXPECTED = frozenset(
    {
        "library_log_record",
        "alert_threshold_crossed",
        "alert_evaluation_failed",
        "export_failing",
    }
)
HELPER_PASS_EXPECTED = frozenset(
    {
        "uncaught_exception",
        "thread_uncaught_exception",
        "unraisable_exception",
        "spend_search",
        "triage_interpret",
        "research_plan",
        "brief",
        "triage_fetch",
    }
)
JSON_PASS_EXPECTED = frozenset({"telemetry_export_disabled"})

UNION_EXPECTED = CONSTANTS_PASS_EXPECTED | HELPER_PASS_EXPECTED | JSON_PASS_EXPECTED
REGISTRY_ADMITTED_EXPECTED = 7
RESIDUE_EXPECTED = 6

# The set arithmetic, as the frozen criterion writes it: 61−8 = 53 = 65−12.
BASE_EVENTS_EXPECTED = 61
NON_LITERAL_BASE_EXPECTED = 8
LITERAL_BASE_EXPECTED = 53
L_EXPECTED = 65
REGISTRY_INTERSECTION_EXPECTED = 12

# --- the egress rule -------------------------------------------------------------------------

# F1a: the rule's own cardinality, over the parser's syntactic status domain (100-999).
F1A_CARDINALITY = 5400
# F1b: the reachable domain. ``101`` is admitted in principle and unreachable in fact: no
# shipped path sends an ``upgrade`` header, and ``_open_headers`` does not refuse one, so a
# future caller supplying it would make ``101`` reachable. F1b therefore covers 200-999.
F1B_CARDINALITY = 4800

# F2: the near-misses, refused under ``fullmatch``.
NEAR_MISSES = (
    "egress_options_200",
    "egress_GET_200",
    "egress_get_99",
    "egress_get_099",
    "egress_get_1000",
    "egress_get_2oo",
    "egress_get_2000",
    "egress_200",
    "get_200",
    "egress_get_200 ",
    "egress_get_200\n",
    "egress_get 200",
    "egress__200",
    "xegress_get_200",
    "egress_get_-100",
    "egress_get_0",
)

# F4: the statuses whose lines survive ``finalize`` with all four fields. ``101`` is the
# rule's lower bound (admitted in principle, unreachable in fact); 600 and 999 are the
# statuses the narrower ``[1-5][0-9]{2}`` rule of the superseded design refused.
F4_STATUSES = (101, 200, 599, 600, 777, 999)

# F5: the egress template's canonical form -- its literal parts and its two attribute paths.
EGRESS_TEMPLATE = (
    ("lit", "egress_"),
    ("fmt", "request.method.lower()"),
    ("lit", "_"),
    ("fmt", "response.status_code"),
)
# F6: the triage template's canonical form.
TRIAGE_TEMPLATE = (("lit", "triage_"), ("fmt", "name"))

# F5.3: the frozen input table the shipped egress template is executed over.
EGRESS_INPUTS = (
    ("GET", 200, "egress_get_200"),
    ("POST", 201, "egress_post_201"),
    ("GET", 600, "egress_get_600"),
    ("HEAD", 599, "egress_head_599"),
    ("DELETE", 999, "egress_delete_999"),
    ("PUT", 418, "egress_put_418"),
)
# F6.3: the seven registry stage names, and one that has no registry row.
TRIAGE_STAGE_NAMES = ("interpret", "fetch", "dossier", "rank", "writeup", "validate", "render")

# Receipt 7: the three template mutations. Each keeps the count of computed sites at 1 and
# still fails the content pin.
TEMPLATE_MUTATIONS = (
    'log.info(f"egress_{request.method.upper()}_{response.status_code}")',
    'log.info(f"egress_{request.method.lower()}_{response.headers[\'status\']}")',
    'log.info(f"egr_{request.method.lower()}_{response.status_code}")',
)


# --- helpers --------------------------------------------------------------------------------


def _schema_document(name: str) -> dict[str, Any]:
    text = files("martes.obs.schema").joinpath(name).read_text(encoding="utf-8")
    return cast(dict[str, Any], parse_json_strict(text))


def _event_name_pattern() -> re.Pattern[str]:
    schema = _schema_document("log_record.schema.json")
    spec = cast(dict[str, Any], schema["$defs"]["snake_case"])
    return re.compile(cast(str, spec["pattern"]))


def _event_name_max_length() -> int:
    schema = _schema_document("log_record.schema.json")
    spec = cast(dict[str, Any], schema["$defs"]["snake_case"])
    return int(spec["maxLength"])


def _is_event_name(value: str) -> bool:
    """True when ``value`` is a name ``martes.log/1`` admits as an event."""
    return (
        len(value) <= _event_name_max_length()
        and _event_name_pattern().fullmatch(value) is not None
    )


def _parsed_sources() -> dict[Path, ast.Module]:
    return {
        path: ast.parse(path.read_text(encoding="utf-8"))
        for path in sorted(SOURCE_ROOT.rglob("*.py"))
    }


def _module_constants(trees: dict[Path, ast.Module]) -> dict[str, str]:
    """The module-level string constants, by name.

    A name defined in two modules with two different values cannot be resolved to one event
    name, so it is skipped; the expected set of discovered names is pinned, so a skipped name
    that mattered fails the pass rather than passing quietly.
    """
    values: dict[str, str] = {}
    ambiguous: set[str] = set()
    for tree in trees.values():
        for node in tree.body:
            name: str | None = None
            value: ast.expr | None = None
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                name, value = node.target.id, node.value
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    name, value = node.targets[0].id, node.value
            if name is None or value is None:
                continue
            if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                continue
            if name in values and values[name] != value.value:
                ambiguous.add(name)
            values[name] = value.value
    for name in ambiguous:
        values.pop(name, None)
    return values


def _literal_event_names(trees: dict[Path, ast.Module]) -> set[str]:
    """L: the event names the literal scan finds over ``src/martes``.

    Three shapes: the first positional argument of a logging call, and the ``event=``
    keyword of ``build_record``. A literal is kept only when it is an event name.
    """
    names: set[str] = set()
    for tree in trees.values():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in LOG_METHODS and node.args:
                first = node.args[0]
                if (
                    isinstance(first, ast.Constant)
                    and isinstance(first.value, str)
                    and _is_event_name(first.value)
                ):
                    names.add(first.value)
            if isinstance(func, ast.Name) and func.id == "build_record":
                for keyword in node.keywords:
                    if keyword.arg != "event":
                        continue
                    value = keyword.value
                    if (
                        isinstance(value, ast.Constant)
                        and isinstance(value.value, str)
                        and _is_event_name(value.value)
                    ):
                        names.add(value.value)
    return names


def _constants_pass(
    trees: dict[Path, ast.Module], constants: dict[str, str]
) -> set[str]:
    """The names a module constant emits as an event."""
    found: set[str] = set()
    for tree in trees.values():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in LOG_METHODS and node.args:
                first = node.args[0]
                if isinstance(first, ast.Name) and first.id in constants:
                    found.add(constants[first.id])
            if isinstance(func, ast.Name) and func.id == "build_record":
                for keyword in node.keywords:
                    if keyword.arg != "event":
                        continue
                    value = keyword.value
                    if isinstance(value, ast.Name) and value.id in constants:
                        found.add(constants[value.id])
    return found


def _forwarders(trees: dict[Path, ast.Module]) -> set[str]:
    """The functions whose parameter is passed as a logging call's first argument."""
    names: set[str] = set()
    for tree in trees.values():
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            parameters = {argument.arg for argument in node.args.args}
            for inner in ast.walk(node):
                if (
                    isinstance(inner, ast.Call)
                    and isinstance(inner.func, ast.Attribute)
                    and inner.func.attr in LOG_METHODS
                    and inner.args
                    and isinstance(inner.args[0], ast.Name)
                    and inner.args[0].id in parameters
                ):
                    names.add(node.name)
    return names


def _helper_pass(
    trees: dict[Path, ast.Module], forwarders: set[str], constants: dict[str, str]
) -> set[str]:
    """The names a forwarder is called with."""
    found: set[str] = set()
    for tree in trees.values():
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in forwarders
                and node.args
            ):
                continue
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                found.add(first.value)
            elif isinstance(first, ast.Name) and first.id in constants:
                found.add(constants[first.id])
    return found


def _json_pass() -> set[str]:
    """The names the telemetry policy's ``log_once_event`` values carry."""
    document = _schema_document("telemetry_policy.json")
    found: set[str] = set()

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "log_once_event" and isinstance(value, str) and value:
                    found.add(value)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(document)
    return found


def _registry_event_names() -> set[str]:
    """The five registry members of the admission set."""
    return (
        set(m1_events())
        | set(m2_events())
        | set(m3_events())
        | set(m4_events())
        | set(event_addenda_events())
    )


def _callee_name(func: ast.expr) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _direct_computed_sites(tree: ast.Module) -> list[int]:
    """The computed event names a logging call's first argument holds."""
    sites: list[int] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in LOG_METHODS and node.args:
            if isinstance(node.args[0], ast.JoinedStr):
                sites.append(node.lineno)
    return sites


def _direct_computed_sites_over(trees: dict[Path, ast.Module]) -> list[tuple[str, int]]:
    sites: list[tuple[str, int]] = []
    for path, tree in trees.items():
        for line in _direct_computed_sites(tree):
            sites.append((str(path.relative_to(SOURCE_ROOT)), line))
    return sites


def _indirect_computed_sites(
    trees: dict[Path, ast.Module], forwarders: set[str]
) -> list[tuple[str, int]]:
    """The computed event names that reach a logger or a forwarder through a name."""
    sites: list[tuple[str, int]] = []
    for path, tree in trees.items():
        for function in ast.walk(tree):
            if not isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            computed: dict[str, int] = {}
            for node in ast.walk(function):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.JoinedStr):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            computed[target.id] = node.lineno
            if not computed:
                continue
            reaches = False
            for node in ast.walk(function):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                callee = _callee_name(node.func)
                if callee is None or not isinstance(node.args[0], ast.Name):
                    continue
                name = node.args[0].id
                if name not in computed:
                    continue
                if callee in forwarders or (
                    isinstance(node.func, ast.Attribute) and node.func.attr in LOG_METHODS
                ):
                    reaches = True
            for line in computed.values():
                if reaches:
                    sites.append((str(path.relative_to(SOURCE_ROOT)), line))
    return sites


def _canonical(node: ast.JoinedStr) -> tuple[tuple[str, str], ...]:
    """The canonical form of an f-string: its literal parts and the source of its parts.

    ``ast.unparse`` is the canonicalisation function: the formatted expressions are compared
    as the source the shipped code writes, not as a reconstructed object.
    """
    parts: list[tuple[str, str]] = []
    for value in node.values:
        if isinstance(value, ast.Constant):
            parts.append(("lit", str(value.value)))
        elif isinstance(value, ast.FormattedValue):
            parts.append(("fmt", ast.unparse(value.value)))
        else:
            raise AssertionError(f"an f-string part is a constant or a formatted value: {value!r}")
    return tuple(parts)


def _joined_str_of_call(tree: ast.Module) -> ast.JoinedStr:
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in LOG_METHODS
            and node.args
            and isinstance(node.args[0], ast.JoinedStr)
        ):
            return node.args[0]
    raise AssertionError("the tree holds no computed logging call")


class _Request:
    def __init__(self, method: str) -> None:
        self.method = method


class _Response:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


def _evaluate(node: ast.JoinedStr, namespace: dict[str, Any]) -> str:
    """Evaluate the shipped template itself over the given names."""
    expression = ast.Expression(body=node)
    ast.fix_missing_locations(expression)
    code = compile(expression, "<shipped-template>", "eval")
    # The code is the repo's own shipped f-string, compiled from its own AST, with no builtins.
    return str(eval(code, {"__builtins__": {}}, namespace))  # noqa: S307


def _line(event: str, **fields: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "ts": format_ts(CREATED),
        "level": "info",
        "component": "martes.test",
        "event": event,
        "schema": LOG_SCHEMA_NAME,
    }
    record.update(fields)
    return record


def _egress_line(status: int) -> dict[str, Any]:
    return _line(
        f"egress_get_{status}",
        endpoint_id="api.example.org",
        duration_ms=12.5,
        path="/v1/things",
        model_tag="qwen3:4b",
    )


# --- the shipped-files set (A6) ---------------------------------------------------------------


def _package_json_files() -> set[str]:
    return {
        path.name
        for path in files("martes.obs.schema").iterdir()
        if path.name.endswith(".json")
    }


def _docstring_json_files() -> set[str]:
    docstring = schema_package.__doc__ or ""
    return set(re.findall(r"``([a-z0-9_.]+\.json)``", docstring))


def test_the_shipped_files_list_is_set_equal_to_the_package() -> None:
    """The docstring's list and the package's files agree, in both directions."""
    assert _docstring_json_files() == _package_json_files()


def test_the_shipped_files_list_names_every_registry() -> None:
    """The three registries the list used to omit are named, and so is the M3 one."""
    listed = _docstring_json_files()
    for name in ("m1_events.json", "m2_events.json", "m1_alerts.json", "m3_events.json"):
        assert name in listed, name


# --- the event-union closure (O-OPS4-6) --------------------------------------------------------


def test_the_literal_scan_finds_the_pinned_number_of_names() -> None:
    trees = _parsed_sources()
    assert len(_literal_event_names(trees)) == L_EXPECTED


def test_the_literal_scan_finds_the_registry_names_it_should() -> None:
    trees = _parsed_sources()
    literals = _literal_event_names(trees)
    registry = _registry_event_names()
    assert len(literals & registry) == REGISTRY_INTERSECTION_EXPECTED
    assert len(literals - registry) == LITERAL_BASE_EXPECTED


def test_the_set_equality_holds_in_both_directions() -> None:
    """``L - registries == BASE_EVENTS - NON_LITERAL_BASE``, both ways."""
    trees = _parsed_sources()
    literals = _literal_event_names(trees)
    registry = _registry_event_names()
    assert literals - registry == BASE_EVENTS - NON_LITERAL_BASE
    assert BASE_EVENTS - NON_LITERAL_BASE <= literals


def test_the_base_set_holds_the_pinned_number_of_names() -> None:
    assert len(BASE_EVENTS) == BASE_EVENTS_EXPECTED
    assert len(NON_LITERAL_BASE) == NON_LITERAL_BASE_EXPECTED
    assert len(BASE_EVENTS - NON_LITERAL_BASE) == LITERAL_BASE_EXPECTED


def test_the_identity_is_written_verbatim() -> None:
    """The set arithmetic is stated with the frozen spelling (U+2212, not a hyphen)."""
    source = Path(__file__).read_text(encoding="utf-8")
    assert "61−8 = 53 = 65−12" in source


def test_the_set_arithmetic_re_derives() -> None:
    trees = _parsed_sources()
    literals = _literal_event_names(trees)
    registry = _registry_event_names()
    assert len(BASE_EVENTS) - len(NON_LITERAL_BASE) == len(literals - registry)
    assert len(literals - registry) == LITERAL_BASE_EXPECTED
    assert len(literals) == L_EXPECTED
    assert len(literals & registry) == REGISTRY_INTERSECTION_EXPECTED


def test_the_three_discovery_passes_find_their_pinned_names() -> None:
    trees = _parsed_sources()
    constants = _module_constants(trees)
    forwarders = _forwarders(trees)
    assert _constants_pass(trees, constants) == CONSTANTS_PASS_EXPECTED
    assert _helper_pass(trees, forwarders, constants) == HELPER_PASS_EXPECTED
    assert _json_pass() == JSON_PASS_EXPECTED


def test_the_partition_re_derives_13_7_6() -> None:
    """The union is 13 names: 7 registry-admitted and 6 registry-free (the residue)."""
    trees = _parsed_sources()
    constants = _module_constants(trees)
    forwarders = _forwarders(trees)
    union = (
        _constants_pass(trees, constants)
        | _helper_pass(trees, forwarders, constants)
        | _json_pass()
    )
    registry = _registry_event_names()
    assert union == UNION_EXPECTED
    assert len(union) == 13
    assert len(union & registry) == REGISTRY_ADMITTED_EXPECTED
    assert len(union - registry) == RESIDUE_EXPECTED


def test_the_registry_free_names_are_base_members_directly() -> None:
    """The residue is in ``BASE_EVENTS`` itself, not only admitted by a registry."""
    trees = _parsed_sources()
    constants = _module_constants(trees)
    forwarders = _forwarders(trees)
    union = (
        _constants_pass(trees, constants)
        | _helper_pass(trees, forwarders, constants)
        | _json_pass()
    )
    residue = union - _registry_event_names()
    assert residue <= BASE_EVENTS
    assert residue == {
        "library_log_record",
        "alert_evaluation_failed",
        "telemetry_export_disabled",
        "thread_uncaught_exception",
        "uncaught_exception",
        "unraisable_exception",
    }


@pytest.mark.parametrize("name", sorted(BASE_EVENTS))
def test_every_base_member_is_admitted(name: str) -> None:
    assert is_admitted_event(name) is True


def test_the_result_digest_write_failure_is_a_named_base_event() -> None:
    """The D3 digest-write failure has its own name, in the base set and the literal scan.

    A run's own result not being persisted is a distinct lifecycle failure: it is named here
    rather than admitted through a registry or the computed egress family, so a future delete
    of the literal fails this pin instead of silently widening the closed event set.
    """
    name = "result_digest_write_failed"
    assert name in BASE_EVENTS
    assert name in _literal_event_names(_parsed_sources())
    assert is_admitted_event(name) is True


@pytest.mark.parametrize(
    "name",
    sorted(
        {
            "research_plan",
            "helper_query",
            "helper_fetch",
            "brief",
            "doi_verify",
            "oa_resolve",
            "acquire_fetch",
            "cas_write",
            "inbox_job",
            "spend_search",
        }
    ),
)
def test_the_ten_m2_events_are_not_refused(name: str) -> None:
    assert is_admitted_event(name) is True


def test_the_event_addenda_event_is_not_refused() -> None:
    """The fourth registry member is load-bearing: without it this event is refused."""
    assert "llm_output_attempt_failed" in event_addenda_events()
    assert is_admitted_event("llm_output_attempt_failed") is True


def test_a_base_literal_survives_finalize_unchanged() -> None:
    """A base event is written, not replaced by the fallback line."""
    for name in ("stage_started", "stage_finished", "command_failed", "config_loaded"):
        record = _line(name)
        assert validate_log_record(record) == [], name
        assert finalize(record, CREATED) == record, name


def test_a_typo_is_refused_and_the_fallback_replaces_the_line() -> None:
    """The typo direction: a name in neither set is refused."""
    record = _line("stage_startede")
    assert is_admitted_event("stage_startede") is False
    replaced = finalize(record, CREATED)
    assert replaced["event"] == "log_record_invalid"


def test_the_fallback_keeps_only_the_run_id_from_the_context() -> None:
    """The consequence of a refusal, stated so it is not mistaken for a partial line."""
    from martes.obs.context import job_scope, run_scope

    with run_scope("r1"), job_scope("pub_0123456789abcdef0123456789abcdef"):
        record = _line("stage_startede", stage="parse")
        replaced = finalize(record, CREATED)
    assert replaced["event"] == "log_record_invalid"
    assert replaced["run_id"] == "r1"
    assert "stage" not in replaced
    assert "job_id" not in replaced


def test_the_three_constants_are_admitted() -> None:
    for name in ("library_log_record", "alert_threshold_crossed", "log_record_invalid"):
        assert is_admitted_event(name) is True


def test_job_id_rides_a_registry_event() -> None:
    """The design's widening: ``job_id`` is admitted on every event, not only one."""
    line = _line(
        "triage_fetch",
        duration_ms=1.0,
        job_id="pub_0123456789abcdef0123456789abcdef",
    )
    assert validate_log_record(line) == []
    assert finalize(line, CREATED) == line


def test_the_context_field_sets_agree() -> None:
    """The sink's whitelist and the M3 check's whitelist are the same set."""
    from martes.obs.counters import _M3_CONTEXT_FIELDS
    from martes.obs.records import BASE_FIELDS

    assert _M3_CONTEXT_FIELDS == BASE_FIELDS | {"run_id", "stage", "job_id"}


def test_the_third_party_record_survives_with_its_own_event() -> None:
    """A third-party record is reduced to ``library_log_record`` and survives."""
    import logging

    from martes.obs.records import library_record

    raw = logging.LogRecord(
        name="third.party",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="a message that is dropped",
        args=(),
        exc_info=None,
    )
    record = library_record(raw)
    assert record["event"] == "library_log_record"
    assert finalize(record, CREATED)["event"] == "library_log_record"


# --- the egress rule (F1a, F1b, F2, F3, F4) ---------------------------------------------------


def test_f1a_the_rules_own_cardinality_is_5400() -> None:
    names = {
        f"egress_{method}_{status}"
        for method in _EGRESS_METHODS
        for status in range(100, 1000)
    }
    assert len(names) == F1A_CARDINALITY
    assert all(is_admitted_event(name) for name in names)


def test_f1b_every_reachable_name_is_admitted() -> None:
    """The reachable domain is 200-999; ``101`` is admitted in principle, unreachable in fact."""
    names = {
        f"egress_{method}_{status}"
        for method in _EGRESS_METHODS
        for status in range(200, 1000)
    }
    assert len(names) == F1B_CARDINALITY
    assert all(is_admitted_event(name) for name in names)


def test_f1b_excludes_the_status_that_is_unreachable_in_fact() -> None:
    """``101`` is admitted by the rule and is not in the reachable set."""
    assert is_admitted_event("egress_get_101") is True
    reachable = {
        f"egress_{method}_{status}"
        for method in _EGRESS_METHODS
        for status in range(200, 1000)
    }
    assert "egress_get_101" not in reachable


@pytest.mark.parametrize("name", NEAR_MISSES)
def test_f2_every_near_miss_is_refused(name: str) -> None:
    assert is_admitted_event(name) is False


def test_f3_the_method_enum_cannot_drift() -> None:
    assert {method.lower() for method in HTTP_METHODS} == set(_EGRESS_METHODS)


def test_the_escaped_pattern_refuses_a_poisoned_member_the_unescaped_one_admits() -> None:
    """``re.escape`` is load-bearing: F3 tests membership, not the characters of a member."""
    poisoned = set(_EGRESS_METHODS) | {"g.t"}
    unescaped = re.compile(
        r"egress_(?:" + "|".join(sorted(poisoned)) + r")_[1-9][0-9]{2}"
    )
    escaped = re.compile(
        r"egress_(?:"
        + "|".join(re.escape(method) for method in sorted(poisoned))
        + r")_[1-9][0-9]{2}"
    )
    assert unescaped.fullmatch("egress_gXt_200") is not None
    assert escaped.fullmatch("egress_gXt_200") is None
    assert is_admitted_event("egress_gXt_200") is False


@pytest.mark.parametrize("status", F4_STATUSES)
def test_f4_the_egress_line_survives_finalize_with_its_four_fields(status: int) -> None:
    record = _egress_line(status)
    assert validate_log_record(record) == []
    written = finalize(record, CREATED)
    assert written["event"] == f"egress_get_{status}"
    for field in ("endpoint_id", "duration_ms", "path", "model_tag"):
        assert field in written, field


def test_f4_a_refused_name_becomes_the_fallback_line() -> None:
    record = _egress_line(200)
    record["event"] = "egress_options_200"
    written = finalize(record, CREATED)
    assert written["event"] == "log_record_invalid"
    assert "endpoint_id" not in written


# --- the computed-name content pins (F5, F6) ---------------------------------------------------


def test_f5_the_count_of_direct_computed_names_is_one() -> None:
    trees = _parsed_sources()
    sites = _direct_computed_sites_over(trees)
    assert len(sites) == 1
    assert sites[0][0] == "egress/transport.py"


def test_f5_2_the_egress_template_is_pinned_by_content() -> None:
    """The shipped template's canonical form is the pinned one."""
    trees = _parsed_sources()
    site = _direct_computed_sites_over(trees)[0]
    tree = trees[SOURCE_ROOT / site[0]]
    assert _canonical(_joined_str_of_call(tree)) == EGRESS_TEMPLATE


def test_f5_3_the_shipped_template_produces_the_pinned_names() -> None:
    trees = _parsed_sources()
    site = _direct_computed_sites_over(trees)[0]
    node = _joined_str_of_call(trees[SOURCE_ROOT / site[0]])
    for method, status, expected in EGRESS_INPUTS:
        produced = _evaluate(node, {"request": _Request(method), "response": _Response(status)})
        assert produced == expected
        assert is_admitted_event(produced) is True


def test_f6_the_count_of_indirect_computed_names_is_one() -> None:
    trees = _parsed_sources()
    forwarders = _forwarders(trees)
    sites = _indirect_computed_sites(trees, forwarders)
    assert len(sites) == 1
    assert sites[0][0] == "orchestrate/triage.py"


def test_f6_2_the_triage_template_is_pinned_by_content() -> None:
    trees = _parsed_sources()
    forwarders = _forwarders(trees)
    site = _indirect_computed_sites(trees, forwarders)[0]
    tree = trees[SOURCE_ROOT / site[0]]
    computed = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.JoinedStr)
    ]
    assert len(computed) == 1
    assert _canonical(computed[0]) == TRIAGE_TEMPLATE


def test_f6_3_the_shipped_template_produces_the_registry_names() -> None:
    trees = _parsed_sources()
    forwarders = _forwarders(trees)
    site = _indirect_computed_sites(trees, forwarders)[0]
    tree = trees[SOURCE_ROOT / site[0]]
    node = next(
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.JoinedStr)
    )
    for stage in TRIAGE_STAGE_NAMES:
        produced = _evaluate(node, {"name": stage})
        assert produced == f"triage_{stage}"
        assert is_admitted_event(produced) is True
    refused = _evaluate(node, {"name": "foo"})
    assert refused == "triage_foo"
    assert is_admitted_event(refused) is False


@pytest.mark.parametrize("mutation", TEMPLATE_MUTATIONS)
def test_f5_4_each_template_mutation_fails_the_pin_while_the_count_stays_one(
    mutation: str,
) -> None:
    """Receipt 7: a same-site template change keeps the count at 1 and fails the pin."""
    tree = ast.parse(mutation)
    assert len(_direct_computed_sites(tree)) == 1
    assert _canonical(_joined_str_of_call(tree)) != EGRESS_TEMPLATE


def test_the_f6_disclosure_names_the_three_traces() -> None:
    """The F6 docstring states all three traces of an unregistered triage stage."""
    from martes.obs import records

    docstring = records.__doc__ or ""
    assert "log_record_invalid" in docstring
    assert "LookupError" in docstring
    assert "no ``run_id``" in docstring
    assert "running" in docstring


# --- the M3 registry (the counter registry and the failure rows) -------------------------------


def test_every_m3_row_carries_a_kind() -> None:
    document = _schema_document("m3_events.json")
    rows = cast(list[dict[str, Any]], document["counters"])
    assert rows
    for row in rows:
        assert row.get("kind") in ("failure", "observability"), row.get("name")


def test_the_failure_rows_are_the_seventeen_m3_f_ids() -> None:
    rows = m3_failure_rows()
    assert len(rows) == 17
    assert set(rows) == {f"M3-F-{number}" for number in range(1, 18)}
    for name in rows:
        assert name.startswith("M3-F-")


def test_the_vocabulary_counters_load_and_their_kind_label_is_closed() -> None:
    """T30: the five vocabulary counters resolve, and an illegal ``kind`` is refused.

    P-1's residual was that ``m3_counters()`` raised for the whole registry once a row named a
    label it had no vocabulary for; because ``finalize()``'s fallback loads every M3 counter,
    the invalid-record path broke with it. Resolving all five here makes that regression fail
    loudly instead of silently erasing the fallback line.
    """
    from martes.obs.counters import m3_counter

    names = (
        "vocabulary_term_count",
        "vocabulary_refused_count",
        "vocabulary_unmapped_count",
        "vocabulary_conflicted_count",
        "mapping_append_refused_count",
    )
    counters = m3_counters()
    for name in names:
        assert name in counters, name
        m3_counter(name)  # resolves through the row's label rules

    terms = m3_counter("vocabulary_term_count")
    for kind in ("class", "predicate", "relation", "unit", "condition"):
        terms.add(kind=kind)
    with pytest.raises(ValueError):
        terms.add(kind="concept")
    with pytest.raises(ValueError):
        terms.add()  # ``kind`` is required, not defaulted

    for name in ("vocabulary_refused_count", "mapping_append_refused_count"):
        counter = m3_counter(name)
        counter.add(reason="ungrounded_term")
        with pytest.raises(ValueError):
            counter.add(reason="not a reason")


def test_the_m3_map_admits_the_vocabulary_refusal_and_the_m1_map_stays_42() -> None:
    """T29: the refusal reason is in the **M3** map, which is what ``m3_event_issues`` reads.

    Putting the reason in the M1 map broke the M1 map's own 42-key derivation
    and left the M3 sink refusing the line. The M1 map is asserted untouched here.
    """
    mapping = _schema_document("m3_events.json")["error_type_for_reason"]["map"]
    assert mapping["paper_vocabulary_refused"] == "ValidationFailed"
    assert len(mapping) == 14
    assert len(_schema_document("m1_events.json")["error_type_for_reason"]["map"]) == 42


def test_every_registered_counter_is_readable_and_unique() -> None:
    counters = m3_counters()
    # ``m3_counters`` keys by name, so two raw rows registering one name collapse silently and
    # ``len(dict) == len(set(dict))`` can never fail. The raw rows are the only place a duplicate
    # is visible: count the M3-registered names before the dict is built (the ``M3-F-13`` row
    # belongs to the M1 registry and is deliberately not served here).
    document = _schema_document("m3_events.json")
    registered = [
        str(row["counter"]["name"])
        for row in document["counters"]
        if str(row["counter"].get("registry", "m3")) == "m3"
    ]
    assert len(registered) == len(set(registered))
    assert len(counters) == len(registered)
    assert "log_record_invalid_count" in counters
    for name, spec in counters.items():
        assert spec.name == name
        assert spec.kind in ("failure", "observability")


def test_an_unregistered_counter_raises() -> None:
    from martes.obs.counters import m3_counter

    with pytest.raises(LookupError):
        m3_counter("not_a_registered_counter")


def test_a_counter_label_outside_the_closed_shape_is_refused() -> None:
    from martes.obs.counters import m3_counter

    counter = m3_counter("provenance_drop_count")
    counter.add(reason="source_missing")
    with pytest.raises(ValueError):
        counter.add(reason="not a reason")
    with pytest.raises(ValueError):
        counter.add(not_a_label="x")


def test_the_invalid_line_counter_is_the_one_the_fallback_site_uses() -> None:
    """The counter is what makes "count == 0" a check that can fail."""
    from martes.obs.counters import m3_counter

    before = m3_counter("log_record_invalid_count").total()
    finalize(_line("stage_startede"), CREATED)
    assert m3_counter("log_record_invalid_count").total() == before + 1


def test_the_oa_egress_refusal_row_declares_the_reason_label() -> None:
    """S33: the refusal counter's label vocabulary is exactly ``["reason"]``.

    The registry row is the source of the label rules (``m3_counters`` reads this row's
    ``labels``), so a label outside this list is refused by ``ClosedCounter._check``.
    """
    document = _schema_document("m3_events.json")
    rows = [
        row
        for row in cast(list[dict[str, Any]], document["counters"])
        if row.get("counter", {}).get("name") == "oa_egress_refused_count"
    ]
    assert len(rows) == 1
    assert rows[0]["counter"]["labels"] == ["reason"]
    # The registry reader sees the same label set the row declares.
    assert m3_counters()["oa_egress_refused_count"].labels == ("reason",)


def test_the_oa_egress_refusal_counter_accepts_the_gates_reasons_and_no_other_key() -> None:
    """S33: the four refusal reasons the gate emits are admitted; any other key is not.

    The reasons are the gate's own four (oa_gate.py's refusal branches), and the label
    rule is a closed shape, so a value outside the shape and a key outside the declared
    set are both refused.
    """
    from martes.obs.counters import counters_delta, counters_snapshot, m3_counter

    reasons = (
        "oa_status_not_open",
        "licence_unknown",
        "operator_licence_unestablished",
        "operator_attestation_invalid",
    )
    counter = m3_counter("oa_egress_refused_count")
    before = counters_snapshot()
    for reason in reasons:
        counter.add(reason=reason)
    delta = counters_delta(before, counters_snapshot())
    assert sum(delta.get("oa_egress_refused_count", {}).values()) == len(reasons)
    for reason in reasons:
        assert counter.value(reason=reason) >= 1
    # A key outside the declared set is refused.
    with pytest.raises(ValueError):
        counter.add(reason=reasons[0], not_a_label="x")
    # The label is required: an unlabelled add is refused.
    with pytest.raises(ValueError):
        counter.add()


def test_the_retention_rules_are_added_and_cited() -> None:
    from martes.obs.schema.decisions import citation_issues, load_decision

    retention = load_decision("retention")
    rules = {str(rule["id"]): rule for rule in cast(list[dict[str, Any]], retention["rules"])}
    assert "m3_stage_rows_are_permanent" in rules
    assert "m3_stage_spend_follows_billing" in rules
    assert "term_mapping_log_is_never_pruned" in rules
    assert rules["term_mapping_log_is_never_pruned"]["source"]
    assert citation_issues("retention") == []


# --- the rotation entry and the README equality (A3) -------------------------------------------


_ROTATION_ROW = re.compile(
    r"^\|\s*`(?P<service>[a-z0-9-]+)`[^|]*\|\s*(?P<profile>[^|]+)\|\s*(?P<size>[^|]+)\|\s*(?P<files>[^|]+)\|$"
)


def _readme_rotation_rows() -> list[tuple[str, int, int]]:
    """The README's rotation rows: (service, max bytes, max files)."""
    text = (REPO_ROOT / "martes" / "README.md").read_text(encoding="utf-8")
    rows: list[tuple[str, int, int]] = []
    for line in text.splitlines():
        match = _ROTATION_ROW.match(line.strip())
        if match is None:
            continue
        if match.group("profile").strip() not in ("container", "proving only"):
            continue
        size = match.group("size").strip()
        megabytes_match = re.match(r"^(\d+) MB$", size)
        assert megabytes_match is not None, size
        megabytes = int(megabytes_match.group(1))
        rows.append((match.group("service"), megabytes * 1024 * 1024, int(match.group("files"))))
    return rows


def _rotation_entries() -> dict[str, tuple[int, int]]:
    document = _schema_document("log_rotation.json")
    entries: dict[str, tuple[int, int]] = {}
    for entry in cast(list[dict[str, Any]], document["compose_services"]):
        entries[str(entry["service"])] = (
            int(entry["max_size_bytes"]),
            int(entry["max_file"]),
        )
    return entries


def _parser_entry_is_deferred() -> bool:
    document = _schema_document("log_rotation.json")
    deferred = cast(list[dict[str, Any]], document.get("deferred", []))
    return any(str(entry.get("service")) == "parser" for entry in deferred)


def test_every_readme_rotation_row_equals_its_data_entry() -> None:
    """A table that drifts from the data fails, in the direction the data states."""
    entries = _rotation_entries()
    rows = _readme_rotation_rows()
    assert rows
    for service, size_bytes, max_files in rows:
        assert service in entries, service
        assert entries[service] == (size_bytes, max_files), service


@pytest.mark.skipif(
    _parser_entry_is_deferred(),
    reason=(
        "the parser's rotation entry is still deferred (log_rotation.json) and the README row "
        "is written by a later step: this group is deferred to CP-5, not passed"
    ),
)
def test_the_parser_rotation_entry_is_live_and_the_table_names_it() -> None:
    entries = _rotation_entries()
    assert "parser" in entries
    assert {service for service, _, _ in _readme_rotation_rows()} == set(entries)


# --- the admin table and the M3-F- namespace (O-OPS4-1, O-OPS4-7) ------------------------------


def _admin_guide_text() -> str:
    return (REPO_ROOT / "martes" / "docs" / "admin.md").read_text(encoding="utf-8")


def _admin_table_rows() -> list[str]:
    """The admin guide's M3-F- rows, located by the heading's line range and the row regex."""
    lines = _admin_guide_text().splitlines()
    start: int | None = None
    for index, line in enumerate(lines):
        if line.startswith("## 9."):
            start = index
            break
    if start is None:
        return []
    rows: list[str] = []
    for line in lines[start + 1 :]:
        if line.startswith("## "):
            break
        if re.match(r"^\| *M3-F-\d+ \|", line):
            rows.append(line)
    return rows


@pytest.mark.skipif(
    "## 9." not in _admin_guide_text(),
    reason=(
        "the admin guide's M3 section is written by a later step (S24): this group is "
        "deferred to CP-5, not passed"
    ),
)
def test_the_admin_table_agrees_with_the_registry_in_both_directions() -> None:
    rows = _admin_table_rows()
    table_ids = {
        match.group(1)
        for match in (re.match(r"^\| *(M3-F-\d+) \|", row) for row in rows)
        if match
    }
    assert table_ids == set(m3_failure_rows())
    assert len(rows) == 17


@pytest.mark.skipif(
    "## 9." not in _admin_guide_text(),
    reason=(
        "the admin guide's M3 section is written by a later step (S24): this group is "
        "deferred to CP-5, not passed"
    ),
)
def test_every_admin_row_names_a_registered_counter() -> None:
    """A row's counter resolves in the registry -- M3's own, or the one existing row it names."""
    from martes.obs.counters import ALERT_INPUT_COUNTERS

    counters = set(m3_counters()) | set(ALERT_INPUT_COUNTERS)
    for row in _admin_table_rows():
        cells = [cell.strip() for cell in row.strip().strip("|").split("|")]
        named = [cell for cell in cells if cell.endswith("_count")]
        assert named, row
        for name in named:
            assert name in counters, name
