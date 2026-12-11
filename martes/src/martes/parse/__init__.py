"""The isolated PDF parser sidecar (M3; design §B.2, §B.7).

``protocol`` is the engine <-> parser file protocol and its atomic write helpers; ``worker`` is
the long-running sidecar that watches the admit spool and publishes ``martes.parse/1`` outputs.
The package is imported by the engine only for its contract types; PyMuPDF is imported lazily by
``worker.parse_document`` and is installed in the parser image alone.
"""

from __future__ import annotations
