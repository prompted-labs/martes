"""The helper edge's refusals (plan S-94): fixed reason codes, never values.

Two named errors, MF-4: a refusal is a code and a fixed sentence, never a term, a URL or any
other input value.

* ``HelperRefused`` -- a helper query, page fetch or tool the runtime refuses: an empty
  filtered query, a cap the child has exhausted, a page outside the run's provider results
  (also enforced by the ``web`` zone), or a search tool in an eval run (Brave ruling §3.3).
* ``MintingRefused`` -- a minting the C-08 rule refuses: a plan whose focus/task copy differs
  from the registered template (a model-minted template is the D2 falsifier), an unknown or
  misordered angle.
"""

from __future__ import annotations

__all__ = ["HelperRefused", "MintingRefused"]


class HelperRefused(Exception):  # noqa: N818 -- a refusal signal, like ToolRefused
    """The helper runtime refused an outbound call, a fetch or a tool. Fixed text, a code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("the helper runtime refused the call")
        self.reason_code = reason_code


class MintingRefused(Exception):  # noqa: N818 -- a refusal signal, like ToolRefused
    """The C-08 minting rules refused a plan or a child. Fixed text, a code."""

    def __init__(self, reason_code: str) -> None:
        super().__init__("the research minting refused the plan")
        self.reason_code = reason_code
