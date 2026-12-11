"""The M1 live-lane cases after S-53a (S-53b), and their criterion sources.

``entries.py`` holds ``M1_SPECS``; the flow/judge bodies sit beside it, one module per
step family (``gate`` for S-69, ``drill`` for S-70, ...). ``tests/live/test_live_m1_drill.py``
runs the one ``daemon_mutating`` case (the S-70 drill, on the M0 ``CATALOG``); every other M1
live test is under ``cases/m1/test_live_m1*.py`` and is checked by ``proving.cases.m1live``
through ``m1_catalog()``.

**No member text.** The criteria and the reports name member ids, counts, codes and hashes only;
request text reaches a triage or eval run only through the runner (``MF-3``: the engine program
reads the pinned request by key from ``evals/c26_v1/products/requests.json``, an engine image
member, and never from an agent shell), and no case in this package prints or asserts on eval
member text (a recorded decision).
"""
