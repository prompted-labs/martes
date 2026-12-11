"""Legs run in the test-runner container (``python -m proving.cases <module>.<function>``).

One module per area. Each leg is a function decorated with ``proving.cases.legs.leg``; it takes
a ``LegContext`` and returns JSON data only (no credential value, no canary, no request text:
the dispatcher refuses a report that holds one). See ``proving.cases.legs``.
"""
