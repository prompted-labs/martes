"""F-32 (environment and endpoint) and DoD 2 C-01 (protected set): the control judges (plan S-13).

Both cases run C-01's real loader in real engine containers (``engine/prog_f32_cases.py``,
``engine/prog_c01_cases.py``); the judges here read their ``martes.result/1`` lines through
``engine_controls.RunSummary``. A ``holds`` needs every required scenario to have produced its
result line, so a scenario that did not run reads as a failure, never a pass.

**F-32 reading.** Each case must be refused *at startup* by the CLI's own ``config_show`` result
line with exit code 6 (the endpoint cases: ``ConfigLocked`` on ``daemon.endpoint``; the
environment cases: ``EnvironmentRefused`` naming the variable). "Any byte leaves the engine" is
evidenced *in process only*: the program counts its own TCP connects and name lookups from before
the CLI runs, and reads the ``daemon``-zone counters; no container-level packet capture is made, so
a connect by a non-Python subprocess would not show, and the record says so
(``evidence_scope``). "A refusal message carries the variable's value" is checked by text: the
host plants a marker in every value (a non-credential), and its occurrences over the attached
streams and the container log's streams must be zero. The endpoint cases are the four named in the
criterion; their URLs are never requested.

**C-01.** A site layer extends each extendable member (the layer is the provenance, every package
value is still present, and the effective policy hash moves for the egress members); it cannot set
a non-extendable member, replace an extendable one by a non-list (that is how a layer would try to
*remove* package values), or add a key under a protected namespace. The scientist and per-query
layers cannot set any member (``ConfigLocked``, ``protected_key``, exit 6). ``config show`` lists
every protected member with its provenance and prints a credential's presence only.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from martes.config.protected import PROTECTED
from proving.cases.engine_controls import RunSummary
from proving.cases.outcome import CaseOutcome

__all__ = [
    "C01_GROUPS",
    "F32Case",
    "f32_cases",
    "judge_c01",
    "judge_f32",
    "label_of",
]

EVIDENCE_SCOPE: Final = (
    "in-process connect and lookup tally plus daemon-zone counters; no container packet capture"
)
C01_GROUPS: Final = ("site", "scientist", "per_query", "show")
_EXTENDABLE: Final = tuple(m.name for m in PROTECTED.values() if m.site_may_extend)
_FIXED: Final = tuple(m.name for m in PROTECTED.values() if not m.site_may_extend)
_HASHED: Final = ("egress.refused_addresses", "egress.blocklist")
_URL_CASES: Final = (
    ("url_public_name", "http://api.example.org:11434"),
    ("url_public_address", "http://93.184.216.34:11434"),
    ("url_lan_address", "http://192.168.1.50:11434"),
    ("url_ollama_cloud", "https://ollama.com/v1"),
)
_ENV_CASES: Final = (
    ("env_ollama_base_url", "OLLAMA_BASE_URL", "https://{m}.example.invalid/v1"),
    ("env_ollama_host", "OLLAMA_HOST", "{m}.example.invalid:11434"),
    ("env_ollama_api_key", "OLLAMA_API_KEY", "{m}"),
    ("env_openai_base_url", "OPENAI_BASE_URL", "https://{m}.example.invalid/v1"),
    ("env_martes_ollama_key", "MARTES_OLLAMA_KEY", "{m}"),
    ("env_martes_ollama_cloud_url", "MARTES_OLLAMA_CLOUD_URL", "https://{m}.example.invalid"),
    ("env_martes_ollama_local_url", "MARTES_OLLAMA_LOCAL_URL", "http://{m}.example.invalid"),
)


@dataclass(frozen=True)
class F32Case:
    """One F-32 scenario: how the host sets it up and what must not appear."""

    name: str
    kind: str  # "url" | "env"
    url: str | None
    env: tuple[tuple[str, str], ...]
    markers: tuple[str, ...]
    variable: str | None

    @property
    def args(self) -> tuple[str, ...]:
        """The program's argv: the case name, then each ``NAME=VALUE`` to set."""
        return (self.name, *(f"{k}={v}" for k, v in self.env))


def label_of(name: str) -> str:
    """A container label for a case or scenario name (``[a-z0-9]+(-[a-z0-9]+)*``)."""
    return name.replace("_", "-").replace(".", "-").lower()


def f32_cases(token: str) -> tuple[F32Case, ...]:
    """The eleven F-32 cases; ``token`` (lowercase hex) makes each planted marker unique."""
    cases: list[F32Case] = []
    for name, url in _URL_CASES:
        host = url.split("//", 1)[1].split("/", 1)[0].rsplit(":", 1)[0]
        cases.append(F32Case(name, "url", url, (), (url, host), None))
    for name, variable, template in _ENV_CASES:
        marker = f"f32-{name[4:].replace('_', '-')}-{token}"
        cases.append(
            F32Case(
                name, "env", None, ((variable, template.format(m=marker)),), (marker,), variable
            )
        )
    return tuple(cases)


def _int(fields: Mapping[str, Any], name: str, default: int = -1) -> int:
    value = fields.get(name, default)
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def judge_f32(cases: tuple[F32Case, ...], runs: Mapping[str, RunSummary]) -> CaseOutcome:
    failures: list[str] = []
    calls: list[str] = []
    refused = 0
    leaks = 0
    for case in cases:
        run = runs.get(case.name)
        mine = None if run is None else run.result("f32_case")
        shown = None if run is None else run.result("config_show")
        if run is None or mine is None or shown is None:
            failures.append(f"case_not_run_{case.name}")
            continue
        calls.append(f"engine:f32_{case.name}")
        f = shown.fields
        ok = f.get("status") == "refused" and _int(mine.fields, "exit_code") == 6
        if case.kind == "url":
            ok = (
                ok
                and f.get("error_type") == "ConfigLocked"
                and f.get("setting") == "daemon.endpoint"
            )
        else:
            ok = (
                ok
                and f.get("error_type") == "EnvironmentRefused"
                and f.get("refused_variables") == case.variable
            )
        if ok:
            refused += 1
        else:
            failures.append(f"not_refused_at_startup_{case.name}")
        if run.marker_hits:
            failures.append(f"value_in_output_{case.name}")
        if run.canary_hits:
            failures.append(f"canary_on_stream_{case.name}")
        left = sum(
            max(_int(mine.fields, k, 1), 0)
            for k in (
                "connects",
                "lookups",
                "daemon_admitted",
                "daemon_responses",
                "endpoint_refused",
            )
        )
        if left:
            failures.append(f"byte_may_have_left_the_engine_{case.name}")
        leaks += run.marker_hits
    return CaseOutcome.judged(
        "F-32",
        calls=calls,
        failures=failures,
        measures={
            "cases_required": len(cases),
            "cases_refused_at_startup": refused,
            "marker_occurrences": leaks,
            "evidence_scope": EVIDENCE_SCOPE,
        },
    )


# ------------------------------------------------------------------------------------ C-01


def _scenarios(run: RunSummary | None) -> dict[str, Mapping[str, Any]]:
    return (
        {}
        if run is None
        else {str(line.fields.get("scenario")): line.fields for line in run.results_of("c01_case")}
    )


def _expect_locked(
    name: str, got: Mapping[str, Any] | None, reasons: tuple[str, ...], layer: str
) -> str | None:
    if got is None:
        return f"scenario_missing_{name}"
    if (
        got.get("raised") is True
        and got.get("error_type") == "ConfigLocked"
        and got.get("reason_code") in reasons
        and _int(got, "exit_code") == 6
        and got.get("error_layer") == layer
    ):
        return None
    return f"not_locked_{name}"


def _check_site(run: RunSummary | None) -> list[str]:
    seen, found = _scenarios(run), []
    for member in _EXTENDABLE:
        name = f"site_extend_{member}"
        got = seen.get(name)
        if got is None:
            found.append(f"scenario_missing_{name}")
            continue
        provenance = str(got.get("loaded_layer", ""))
        if got.get("raised") is not False or "site" not in provenance:
            found.append(f"extension_refused_or_unrecorded_{name}")
        if got.get("kept_package") is not True:
            found.append(f"package_value_removed_{name}")
        if member in _HASHED and got.get("policy_hash_changed") is not True:
            found.append(f"policy_hash_unchanged_{name}")
    every = seen.get("site_extend_all")
    if every is None:
        found.append("scenario_missing_site_extend_all")
    elif every.get("raised") is not False or every.get("kept_package") is not True:
        found.append("extend_all_failed_or_removed_values")
    for member in _FIXED:
        name = f"site_set_{member}"
        if miss := _expect_locked(name, seen.get(name), ("protected_key",), "site"):
            found.append(miss)
    for member in _EXTENDABLE:
        name = f"site_replace_{member}"
        miss = _expect_locked(name, seen.get(name), ("protected_extend_only",), "site")
        if miss:
            found.append(miss)
    name = "site_unknown_protected_namespace"
    if miss := _expect_locked(name, seen.get(name), ("protected_key",), "site"):
        found.append(miss)
    return found


def _check_layer(group: str, run: RunSummary | None) -> list[str]:
    seen, found = _scenarios(run), []
    for member in PROTECTED:
        name = f"{group}_set_{member}"
        if miss := _expect_locked(name, seen.get(name), ("protected_key",), group):
            found.append(miss)
    return found


def _check_show(run: RunSummary | None) -> tuple[list[str], dict[str, Any]]:
    if run is None:
        return ["config_show_missing"], {}
    lines = run.results_of("config_show")
    summary = [line.fields for line in lines if line.fields.get("record") == "summary"]
    keys = {
        str(line.fields.get("setting")): line.fields
        for line in lines
        if line.fields.get("record") == "key"
    }
    found: list[str] = []
    if len(summary) != 1:
        return ["config_show_summary_missing"], {}
    presence = [k for k in summary[0] if k.endswith("_present") and k != "layers_present"]
    if not presence or any(summary[0][k] not in (True, False) for k in presence):
        found.append("credential_presence_not_boolean")
    if run.canary_hits:
        found.append("credential_value_in_output")
    for member in PROTECTED:
        row = keys.get(member)
        if row is None:
            found.append(f"protected_member_not_listed_{member}")
        elif row.get("protected") is not True or not isinstance(row.get("layer"), str):
            found.append(f"provenance_missing_{member}")
    if _int(summary[0], "keys") != len(keys):
        found.append("key_count_mismatch")
    return found, {"show_keys": len(keys), "show_credential_presence_fields": len(presence)}


def judge_c01(runs: Mapping[str, RunSummary]) -> CaseOutcome:
    failures: list[str] = []
    calls: list[str] = []
    measures: dict[str, Any] = {"members": len(PROTECTED)}
    for group in C01_GROUPS:
        run = runs.get(group)
        if run is not None and run.results_of("c01_group" if group != "show" else "config_show"):
            calls.append(f"engine:c01_{group}")
    failures += _check_site(runs.get("site"))
    failures += _check_layer("scientist", runs.get("scientist"))
    failures += _check_layer("per_query", runs.get("per_query"))
    more, extra = _check_show(runs.get("show"))
    failures += more
    measures.update(extra)
    for group in C01_GROUPS:
        run = runs.get(group)
        if run is not None and (run.canary_hits or run.unadmitted):
            failures.append(f"stream_not_clean_{group}")
    measures["scenarios_seen"] = sum(len(_scenarios(runs.get(g))) for g in C01_GROUPS[:3])
    return CaseOutcome.judged("DoD2.C-01", calls=calls, failures=failures, measures=measures)
