"""The M0-credited contract priors of the S-68 predicate (DoD 0 (c); the plan record § 6).

The predicate in ``cases/m1/reruns.py`` compares each M1 contract's prompt-registry sha256 and
contract schema hash against the M0-credited versions. No staged run record carries either hash
(measured across all 40 staged S-18/S-19 records), and ``artifacts/`` is not in the test-runner
image, so the priors live here as committed constants -- the repo's pin-module pattern, provenance
in this docstring.

**Provenance.** Prompts are M0's 0.1.0 templates at commit ``fa29e33`` (S-08; the prompt leg is
convention-stable: sha256 over the template file's bytes, which equals the registry's served-text
digest); the credited values are recorded in the run record. Schemas are the
contracts at M0 commits ``23046a0`` (``S-07: typed contracts`` -- both ``QuerySpec`` and
``WriteUp`` are introduced there) and ``1d9ddfc`` (``S-07: RequestDerived taint wrapper`` --
``query_spec.py``/``write_up.py`` unchanged); the credited values are recorded in
the run record and re-derived at both commits at fix time (the change record § 3).

**Two schema-hash conventions exist in this repo; only one is compared.** The comparison uses
the **shipped instrument's convention** (``reruns.current_hashes``): sha256 of
``json.dumps(Model.model_json_schema(), sort_keys=True)`` encoded UTF-8 (default separators).
The **S-33 record's convention** (``json.dumps(schema, sort_keys=True, separators=(",", ":"),
ensure_ascii=False)``) produces different values; they are recorded below **only** so a reader
who finds the S-33 table cannot mistake them for the compared priors -- they are never compared
against anything in this repo. The prompt leg has a single convention (file bytes) and is
unaffected.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

__all__ = ["M0_PRIORS"]

M0_PRIORS: Final[Mapping[str, Mapping[str, str]]] = MappingProxyType(
    {
        "query_spec": MappingProxyType(
            {
                "prompt_sha256": (
                    "5e3ffbbf3a7365365830d9d647aa9cae5e09f3c505a9fefd476565c9bb3f3c45"
                ),
                "contract_sha256": (
                    "7d342376c62de0a3d9edab3a55eb351e388a0a15ad0b14e8a40468f494030ff6"
                ),
            }
        ),
        "write_up": MappingProxyType(
            {
                "prompt_sha256": (
                    "f27dfb6aa6f7741ac54da1fc89892c9f55e8de6e0588fb6ba86c694573bea8b9"
                ),
                "contract_sha256": (
                    "751b50fe7b497b56cb8fa0c5bb605ae9765c9008ade929f9231c99b67bd0aaf7"
                ),
            }
        ),
    }
)
"""The M0-credited prior for each M1 contract, one named field per leg.

``prompt_sha256`` -- M0's prompt-registry hash (sha256 over the template's bytes, convention
stable). ``contract_sha256`` -- M0's schema hash under the **shipped** convention, the only
convention the predicate compares. The **S-33-record-convention** values, recorded here in
prose only and never compared, are
``606bce4f79d417d8e7b7ec806d909f73b85860331b9d06feec64c01a3d607f51``
(``query_spec``) and
``088d0e58556811f3756956bec6e27ae05e307a02d7e6136928e63e7093c67199`` (``write_up``) -- the
same schemas under the other convention.
"""
