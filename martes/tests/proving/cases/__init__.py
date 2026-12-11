"""The M0 proving and control cases (plan S-13; CP-D1 pins; CP-D0 N-3 and C1 to C8).

Test code only: lives under ``martes/tests/``, which the engine image never holds (S-10 image
scan) and no product module imports (S-11). Imported as ``proving.cases``.

**What S-13 delivers and what it does not.** S-13 authors every case the verifier runs in S-15 to
S-26 and proves offline that each one collects, is marked correctly, is refused without the
runner's explicit live authorisation, and judges correctly on recorded-shape inputs. It runs
nothing live and records no evidence: every verdict is the verifier's.

* ``catalog`` -- one ``CaseSpec`` per case: its id, the steps that run it, its pinned criterion
  (verbatim, also carried in the case's docstring), its test node and its markers;
* ``authorise`` -- the live authorisation: ``MARTES_PROVING_STEP`` must name a step the case
  belongs to; a ``daemon_mutating`` case belongs to S-18 only;
* ``outcome`` -- ``CaseOutcome``: ``holds``, ``fails``, ``recorded``, ``incomplete`` or
  ``not_run``. A ``holds`` or ``recorded`` outcome must cite at least one real call it observed,
  so no case passes by skipping its call, and may carry no required limb left ``not_run``
  (``record_limb``): such a case is ``incomplete``, not passed;
* ``site`` -- test configuration layers (the site TOML a case runs with), written to staging;
* ``harness`` -- the host side of a live case: the session, image pins, engine and test-runner
  launches, the streams a sink scan needs;
* ``hostcheck`` -- the A15 host listen pre-check (read-only listing of the daemon's port);
* ``legs`` and ``python -m proving.cases`` -- the in-container side: a registered leg run in the
  test-runner container, reporting JSON to staging (no value of any canary in it);
* ``engine/`` -- programs run in the engine container as ``python -c <source>``: they import
  only ``martes`` and the standard library and report only through ``martes.obs.emit_result``.
"""

# D2 (PT-0 live attempt): ``capture`` and ``proving.runner`` import each other at package level
# (``capture.capture`` -> ``proving.runner.ids`` -> ``proving.runner`` -> ``session`` ->
# ``capture.capture``), so a process whose first import is ``capture.*`` dies on a partially
# initialised module. Entering through ``proving.runner`` first resolves both. This package's
# init runs before ``python -m proving.cases`` and before every module under it, so every case
# process enters the cycle from the side that works. The cycle itself is the runner owner's
# (handoff); ``selftest/test_entry_points.py`` imports every entry in a fresh process.
import proving.runner  # noqa: E402, F401
