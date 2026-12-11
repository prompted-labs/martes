"""The PT-10 classifier qualification harness. Test code only.

Imported as ``proving.pt10``; nothing here is product code and the engine image never holds it.
Each module is imported by its own name (no re-exports), so importing one pulls in only what
it uses:

* ``manifest`` -- the eval-set manifest (labels and hashes, never text) and its predicates;
* ``records`` -- the incremental structural records; a record can hold no text; the
  numeric answer fields and the closed invalid classes are the shared judge definition here;
* ``stats`` -- Clopper-Pearson bounds and the nearest-rank percentile;
* ``passes`` / ``variant`` -- P1 to P4 and their orders; ``variant`` is the recorded tombstone
  of the retired seam configurations;
* ``classify`` -- one scored call through the product path, judged by the product's composition;
* ``gates`` -- every gate, computed from the records;
* ``run`` -- one model's run: passes, cold samples, canary limb, the retired-diagnostic record,
  verdict;
* ``rerun`` -- the re-run limbs;
* ``parser_fixtures`` -- the strict-output fixtures against the seam's numeric response path;
* ``heartbeat`` -- the latency-window heartbeat and load-average records (L14);
* ``closure`` / ``carry`` -- the import-closure script and the carry-check tool.
"""
