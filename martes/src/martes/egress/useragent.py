"""The ``web``/``acquire`` zone User-Agent (robots ruling § 1.1; plan S-90).

``MARTES_USER_AGENT`` is the package-coded constant every ``web``- and ``acquire``-zone request
must send (the F-48 UA limb): the RFC 9309 product token is ``martes`` (letters/hyphen only, and
a substring of the header value). The ruling's template reserved a ``<project-url>`` slot
(``martes/<version> (+<project-url>; research client)``); the slot is omitted because this
package has no project or organisation URL free of personal identifiers to put there, and the
ruling permits omission. ``MARTES_CONTACT_ADDRESS`` never appears here: the test infrastructure
classes that address as a credential canary, so a User-Agent carrying it would fail F-24's
credential-echo fence by construction. The contact address travels only in ``service``-zone
parameters where a service's own etiquette asks for it (Crossref ``mailto``, Unpaywall
``?email=``), never in a ``web``/``acquire`` header.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _distribution_version

__all__ = ["MARTES_USER_AGENT"]


def _package_version() -> str:
    try:
        return _distribution_version("martes")
    except PackageNotFoundError:
        return "0.0.0"


MARTES_USER_AGENT: str = f"martes/{_package_version()} (research client)"
