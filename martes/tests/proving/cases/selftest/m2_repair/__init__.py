"""The M2 research-loop repair proving harness (R3; panel ruling §3, §4).

Five claims the ruling makes mechanically checkable are exercised **offline** here, against
the real S-97 run path and the real acceptance check:

* **R-1** -- one durable outcome row per child attempt, on every exit path;
* **R-2** -- a raising child's usage is metered exactly once;
* **R-3** -- ``_angle_document`` renders the state it is handed (earlier children's material);
* **R-4** -- no code path mints a DOI; the ``.nominated`` mutation sites stay exactly three;
* **R-5** -- a non-empty nomination through the real code path, offline.

**What this package cannot prove.** No offline fixture proves that a live provider follows the
angle rule. The model seam is pydantic-ai's ``TestModel`` and the search/scholarly/acquisition
collaborators are scripted, so a green run proves the *code path*, never live model behaviour.
The live M2 run is the evidence for that, and it is not run here.
"""

__all__: tuple[str, ...] = ()
