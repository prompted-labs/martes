"""C-21 hazard-list data: ``hazard_list.json`` and its closed schema ``hazard_list.schema.json``.

Data only. The loader, the entry and citation ids, and the hazard evaluation records belong to
``martes.hazards`` (S-44). Rules: one entry per element and class, element level only, a public
regulator, standards-body or handbook source per entry, and a category-level basis line.

Disclosed coverage gaps (S-37f): the explosive class has no element entries and so screens
nothing; seven common metals on the 40 CFR 401.15 toxic-pollutant page (antimony, chromium,
copper, nickel, selenium, silver, zinc) are deliberately not entered; and a radioactive element
is covered only when an entry names it. A candidate that matches no entry is not cleared of any
hazard. Each entry's ``site_lockable`` field is inert (``martes.hazards.loader``).
"""

from __future__ import annotations

from typing import Final

LIST_FILE: Final = "hazard_list.json"
SCHEMA_FILE: Final = "hazard_list.schema.json"
