"""Programs run in the engine container as ``python -c <source>`` (plan S-13; harness).

The engine image holds no test code (S-10 image scan), so a case that needs product code to run
**in the engine container** passes one of these files' source on the command line. Each program:

* imports only ``martes``, its runtime dependencies and the standard library, never a package
  under ``martes/tests/`` (an offline test checks every import);
* reads its inputs from ``sys.argv[1:]`` and, for canaries, from the process environment by
  name: no credential value is ever on the command line;
* reports through ``martes.obs.emit_result`` (``martes.result/1``), which the engine's fd
  filter admits, or by its exit status; it prints nothing else.

This package marker exists for the linters and type checker; nothing imports a program.
"""
