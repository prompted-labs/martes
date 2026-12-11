"""The PT-10 scored cases (plan S-53a; G1 card DoD 1; G1 amendments 1 and 3). Test code only.

Imported as ``proving.cases.pt10``. The catalog (``proving.cases.catalog``) imports ``entries``
lazily; nothing here is product code and the engine image never holds it. The carry rule puts this
directory in the classifier watched set (amendment 3 section 3.2, 5 (a)).

* ``entries`` -- the ``CaseSpec`` of each case, criterion verbatim;
* ``pins`` -- the governing leg's pin (single leg; the challenger leg recorded retired)
  and the fixed paths;
* ``inputs`` -- the run inputs file and the freeze-bundle check (a scored call before CP-F1 is
  void);
* ``assemble`` -- the host-side assembly of one model's run (client, observer, sinks, settings);
* ``procedure`` -- the scored procedure of one model and the re-run limb procedure;
* ``judge`` -- a report to a ``CaseOutcome``;
* ``test_live_pt10`` -- the live-marked cases, run only by ``python -m proving.runner live``.

**Execution context (stated, not assumed).** The scored cases run in the verifier's pytest process
on the host, through the product's C-06 client over a bare-host test layer to the loopback daemon,
because the canary limb scans the M1 sink set, which is host-visible (``proving.sinks.m1``). The
container reach of the daemon is S-54's limb, not PT-10's.

**No member text.** A case loads a member only through ``proving.runner.requests`` at run time, to
send it to the local daemon. Nothing here prints, logs, asserts on or records member text; every
offline test uses the synthetic set of ``proving.pt10.synthetic``.
"""
