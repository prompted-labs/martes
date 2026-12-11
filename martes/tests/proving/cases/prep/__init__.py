"""The M1 preparation cases: S-54 pre-read and PT-11 (a) reach, S-55 development mode,
S-56 pin-evidence fetch.

None of these is cited as DoD evidence (NQ-1). Each is authorised for exactly its own step
(``proving.cases.authorise``) and never runs in the offline suite. Member text is read only by the
harness at run time, to be sent to the local daemon (a recorded decision); nothing here holds it.

* ``entries`` -- the catalog entries, criterion verbatim;
* ``preread`` -- S-54: the container's read-only daemon reads, and PT-11 (a)'s reach judgement;
* ``devmode`` -- S-55: one development round on the development split, with the early-warning
  figures;
* ``pin_evidence`` -- S-56: the zero-daemon guard and the evidence fetch (runs in the test-runner);
* ``m1live`` -- collection and authorisation rules for the M1 live cases.
"""
