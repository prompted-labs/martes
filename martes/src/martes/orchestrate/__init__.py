"""C-19 orchestrate: the database-only triage state machine (design C-19; plan S-47).

``run_triage`` runs one ``martes triage``: wrap the request, bind-check the daemon, gate (C-02),
interpret, fetch, dossier, rank, write-up, validate and render, with the run row, spend ceiling,
progress reports and the stage logging around it. ``triage_from_config`` wires the production
collaborators (``martes.orchestrate.compose``). Research is reported absent: no ``research`` step
runs at M1, and the master result says so.

* ``triage`` -- the state machine, its services protocols and outcome;
* ``bind`` -- the A9 daemon bind check (bare host observed; container ``not_observed_by_engine``);
* ``assemble`` -- the interpret and write-up prompt inputs;
* ``failure`` -- the closed reason codes, error types and exit codes of a failed run;
* ``spend`` -- the spend meter and the price table;
* ``progress`` -- the interval reports; ``settings`` -- configuration and flags, resolved once.
"""

from martes.orchestrate.bind import check_daemon_bind, classify_listener
from martes.orchestrate.compose import open_triage_services, triage_from_config
from martes.orchestrate.errors import SpendCapReached
from martes.orchestrate.failure import Failure, failure_of, status_for_exit
from martes.orchestrate.ingest import (
    IngestOutcome,
    IngestServices,
    ingest_from_config,
    open_ingest_services,
    run_ingest,
)
from martes.orchestrate.research import (
    ResearchOutcome,
    ResearchServices,
    open_research_services,
    research_from_config,
    run_research,
)
from martes.orchestrate.settings import TriageOptions, TriageSettings
from martes.orchestrate.spend import PriceTable, SpendMeter, load_price_table
from martes.orchestrate.triage import (
    TriageDaemon,
    TriageOutcome,
    TriageServices,
    run_triage,
)

__all__ = [
    "Failure",
    "IngestOutcome",
    "IngestServices",
    "PriceTable",
    "ResearchOutcome",
    "ResearchServices",
    "SpendCapReached",
    "SpendMeter",
    "TriageDaemon",
    "TriageOptions",
    "TriageOutcome",
    "TriageServices",
    "TriageSettings",
    "check_daemon_bind",
    "classify_listener",
    "failure_of",
    "ingest_from_config",
    "load_price_table",
    "open_ingest_services",
    "open_research_services",
    "open_triage_services",
    "research_from_config",
    "run_ingest",
    "run_research",
    "run_triage",
    "status_for_exit",
    "triage_from_config",
]
