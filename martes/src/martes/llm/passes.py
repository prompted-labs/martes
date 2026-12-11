"""``StructuredInputPass`` (design T-4 "Passes"; K-47; plan A3).

A pass for payloads that contain no request text by construction. At M0 it is built from
``ShippedFixture`` parts only: an id in the package's fixture manifest, with its SHA-256, read
from the package (``martes.fixtures.loader``). ``DoiInput`` (M2) and ``PaperContentRef``
(M1/M3) are absent. Any other part -- a string, bytes, or a ``RequestDerived`` value
(``martes.contracts``) -- is refused by type at construction, so a pass can never carry free text.
A ``RequestDerived`` part is refused first and by name (``request_derived_refused``): request
text reaches a provider only under the ``GatePass`` that C-02 issues from M1 (design T-4), which
is absent at M0.

The pass **is** the payload: C-06 builds a remote-role call's user message from the pass's parts
and from nothing else (``martes.llm.client``), and binds the pass in the call context with
``pass_scope`` for C-04's ``daemon`` zone check (``martes.egress.passes``).

**Final, immutable, and bound to the package (S28-14).** ``StructuredInputPass`` cannot be
subclassed (``__init_subclass__`` refuses), every check of a pass is ``type(p) is
StructuredInputPass``, never a name or ``isinstance``, and the pass is immutable after
construction (``__slots__`` with a refusing ``__setattr__``/``__delattr__``, S-62a F-01). Its
parts are verified against the **package** fixture manifest
only (``martes.fixtures.loader.package_content``): the ``manifest`` argument is accepted only when
it is the package's own manifest, and is otherwise refused. The remote-role content check
(``martes.llm.binding``) re-verifies every part the same way at every request, so a pass whose
parts were swapped or changed after construction carries no text at all.

Construction sites are limited to ``ingest``, ``doctor`` and the proving-test runner (K-47; the
S-11 construction-site scan). Each construction is recorded as the ``policy_structured_input``
event and counter, which carry no part content.
"""

from __future__ import annotations

from typing import Any, ClassVar, Final, Literal, NoReturn, final

from martes.contracts import RequestDerived
from martes.egress import DaemonPass
from martes.fixtures.loader import (
    FixtureManifest,
    PersistText,
    ShippedFixture,
    package_content,
)
from martes.obs import counter, get_logger

__all__ = [
    "MAX_PARTS",
    "PayloadClass",
    "StructuredInputPass",
    "refuse_request_derived",
    "request_derived_refused",
]

MAX_PARTS: Final = 16

PayloadClass = Literal["request_derived", "fixture", "paper"]

_log = get_logger("martes.llm")


def request_derived_refused(value: object, *, site: str) -> bool:
    """True, with the refusal recorded (never the text), if ``value`` is ``RequestDerived``."""
    if not isinstance(value, RequestDerived):
        return False
    counter("llm_request_derived_refused_count").add(site=site)
    _log.warning(
        "request_derived_refused",
        reason_code="request_derived_refused",
        payload_class=value.payload_class,
    )
    return True


def refuse_request_derived(value: object, *, site: str) -> None:
    """Refuse a ``RequestDerived`` value where only shipped content may go."""
    if request_derived_refused(value, site=site):
        raise TypeError("request-derived text never enters a StructuredInputPass")


@final
class StructuredInputPass(DaemonPass):
    """A pass over shipped fixtures only. See the module docstring."""

    pass_kind: ClassVar[str] = "StructuredInputPass"  # noqa: S105 - a pass kind, not a secret
    variant: ClassVar[str] = "ShippedFixture"

    __slots__ = ("__weakref__", "_parts")

    _parts: tuple[ShippedFixture, ...]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("StructuredInputPass is final")

    def __init__(self, *parts: ShippedFixture, manifest: FixtureManifest | None = None) -> None:
        if manifest is not None and not (
            type(manifest) is FixtureManifest and manifest.is_package is True
        ):
            raise TypeError("a StructuredInputPass verifies against the package manifest only")
        if not parts or len(parts) > MAX_PARTS:
            raise ValueError("a StructuredInputPass holds 1 to 16 shipped fixtures")
        for part in parts:
            refuse_request_derived(part, site="structured_input_pass")
            if type(part) is not ShippedFixture:
                raise TypeError("a StructuredInputPass is built from ShippedFixture parts only")
            if package_content(part) is None:
                raise TypeError("a part is not a fixture of the package manifest")
        object.__setattr__(self, "_parts", tuple(parts))
        counter("llm_structured_input_pass_count").add(parts=len(parts))
        _log.info("policy_structured_input")

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("a StructuredInputPass is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("a StructuredInputPass is immutable")

    @property
    def parts(self) -> tuple[ShippedFixture, ...]:
        return self._parts

    @property
    def payload_class(self) -> PayloadClass:
        """Every part is a shipped fixture, so the payload class is ``fixture``."""
        return "fixture"

    @property
    def persist_text(self) -> PersistText:
        """``never`` if any part is ``persist_text: never`` (it can only narrow).

        Read from the package entry of each part; a part that no longer verifies reads ``never``.
        """
        for part in self._parts:
            content = package_content(part)
            if content is None or content[0].persist_text == "never":
                return "never"
        return "allowed"

    @property
    def fixture_ids(self) -> tuple[str, ...]:
        return tuple(p.fixture_id for p in self._parts)
