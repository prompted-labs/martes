"""``GatePass`` and its issuer (design T-4 "Passes"; DoD 2; plan S-40).

``GatePass`` is the pass C-02 issues when **both** policy layers pass a ``triage`` or ``ask``
request. It is bound to the run's ``run_id``, and it is the only pass under which a
``RequestDerived`` payload may reach a remote role. C-06 admits it (``LedgeredModel`` and
``DaemonClient.chat``) and so does C-04's ``daemon`` zone (``martes.egress.DaemonPass``): the
zone checks only that a pass of a designed kind is bound.

**Constructible only through the issuer.** ``GatePass(...)`` without the issuer's private mint
is ``TypeError``; the class is final (a subclass is refused), cannot be copied or pickled, and
every check of a pass is ``type(p) is GatePass`` and membership in the set of passes the issuer
minted -- an instance built around ``__init__`` (``object.__new__``) is in no set and is refused.
``GatePassIssuer.issue`` refuses unless:

* ``layer1_passed`` is exactly ``True``;
* the evidence of layer 2 is a ``ClassifierReply`` that ``DaemonClient.classify`` minted, made in
  the issuer's own run (``reply_minted``), and C-02's strict parse of it
  (a ``PolicyDecision``) says ``allow``;
* the issuer's run is the run in progress, and this issuer has not issued before.

Construction sites of ``GatePassIssuer`` are limited to ``martes.policy`` (S-42), and of
``GatePass`` to this module: that is a static scan rule (S-50), labelled pattern-dependent. The
type seal is **mechanical against accidents and against a different module building a pass the
ordinary way**; a module that deliberately reaches the private mint defeats it, which is what the
scan and the verifier's planted module are for. What C-06 cannot check is that the
``PolicyDecision`` handed to ``issue`` is the strict parse of that reply: that is C-02's rule and
S-42's test.

**What a pass carries.** ``payload`` is the per-call content: ``RequestDerived`` values (the
request, or a message built from it) and plain ``str`` values (run content C-19 builds from typed
values only: a ``QuerySpec``, a ``RankResult``, evidence records). ``fixtures`` are shipped
fixtures, the only source of function-tool definitions (FU-M0-24: a tool a cloud-backed agent
uses is a shipped definition carried in its pass; a ``RequestDerived`` or ``str`` payload is
never a tool definition). ``carrying`` returns a new pass of the same run for one call; the
issued pass itself carries nothing.

``persist_text`` is ``never`` for every ``GatePass``: the request-derived taint is the default
for a pass of this kind, and it can only narrow what is stored.

**Immutable after minting (S-62a F-01).** ``GatePass`` declares ``__slots__`` and its
``__setattr__``/``__delattr__`` refuse every write, like ``RequestDerived`` and
``ClassifierReply``: nothing can re-point a minted pass at another run id, swap the request text
it carries, or hang a stray attribute off it. ``DaemonPass`` (``martes.egress.passes``) closes
the same hole for every pass type.

**``RenderPass`` — one rendered page image (S85; design R1).** A ``RenderPass`` is the pass the
vision transcription call runs under. It carries one page's PNG image and the transcription
prompt's user document (``prompt_input``), and it binds the run, the publication, the page, the
role and the prompt id. It is minted only through ``RenderIssuer.rendering`` (``_MINT``), which
**re-derives** ``image_sha256``, ``page_id`` and ``prompt_input`` from what it was handed and
refuses a ``page_id`` that is not ``page_id_for(publication_id, page, sha256(image))`` — a caller
cannot name a page id that does not correspond to the image it is passing (F92, SEC-R8-15). The
type is ``@final``, has no ``__dict__``, refuses copy/pickle, and its ``__repr__`` prints neither
the prompt document nor the image. ``RenderIssuer`` is a plain class that holds only its run id:
no ``GatePassIssuer`` reference, no reachable ``issue`` (F78). ``RenderPass.payload_class`` is
``paper`` and ``persist_text`` is ``never`` — the type's contract (IO-R8-E3). The type seal is
mechanical against accidents; a module that imports the private ``_MINT`` can still forge one,
which is what the product scan pins both the ``RenderIssuer(`` call literal and the class name
for.

**``DocumentPass`` — one admitted document row (S88; the document lane).** A ``DocumentPass`` is
the authorization basis the document lane lacked: it is bound to the run and to the admitted
inbox row's ``document_id``, carries per-call ``str`` payloads only, and is minted only through
``DocumentIssuer.admitting(row)`` (``_MINT``), whose mint predicate **is** the O-SEC-3 egress
predicate (``require_oa_egress``) run on that same row. It carries no request text, no fixtures,
no bytes, no publication id and no prompt id. ``admitted_pass_for_row`` is the one mutual-exclusion
rule — a DOI row admits an admitted ``GatePass``, a document row admits only an admitted
``DocumentPass`` for its own document — and it is called at ``run_pipeline``'s first act and at
both stage seams. The pass binds the model role ``DOCUMENT_PASS_MODEL_ROLE`` (``"ingestion"``);
a call under any other role refuses ``DocumentPassRefused("document_pass_role_mismatch")``.
"""

from __future__ import annotations

import hashlib
import re
import weakref
from typing import Any, ClassVar, Final, NoReturn, Protocol, final

from martes.contracts import RequestDerived
from martes.contracts.inbox_job import DocumentOrigin, InboxJob
from martes.contracts.policy_decision import ALLOW, PolicyDecision
from martes.egress import DaemonPass
from martes.fixtures.loader import PersistText, ShippedFixture, package_content
from martes.llm.classifier import ClassifierReply, reply_minted
from martes.llm.errors import DocumentPassRefused, GatePassRefused
from martes.llm.oa_gate import require_oa_egress, valid_document_id
from martes.llm.passes import PayloadClass
from martes.markdown.visuals import page_id_for, transcription_input
from martes.obs import current_run_id, get_logger
from martes.obs.counters import m1_counter

__all__ = [
    "DOCUMENT_PASS_MODEL_ROLE",
    "MAX_FIXTURES",
    "MAX_IMAGE_BYTES",
    "MAX_PAYLOAD",
    "DocumentIssuer",
    "DocumentPass",
    "GatePass",
    "GatePassIssuer",
    "RenderIssuer",
    "RenderMinter",
    "RenderPass",
    "admitted_pass_for_row",
    "document_pass_admitted",
    "document_pass_minted",
    "gate_pass_admitted",
    "gate_pass_minted",
    "render_pass_admitted",
    "render_pass_minted",
]

MAX_PAYLOAD: Final = 16
MAX_FIXTURES: Final = 16
# One rendered page image is at most 8 MiB (8d §A/8e §6); a PNG always starts with this signature.
MAX_IMAGE_BYTES: Final = 8 * 1024 * 1024
_PNG_MAGIC: Final = b"\x89PNG\r\n\x1a\n"
_RUN_ID: Final = re.compile(r"[0-9a-z]{1,64}")
_PAGE_ID: Final = re.compile(r"pg_[0-9a-f]{32}")
_MINT: Final = object()
_MINTED: weakref.WeakSet[GatePass] = weakref.WeakSet()
_RENDER_MINTED: weakref.WeakSet[RenderPass] = weakref.WeakSet()
_DOCUMENT_MINTED: weakref.WeakSet[DocumentPass] = weakref.WeakSet()

# The one C-06 model role a ``DocumentPass`` may be used under. The four ingestion agent roles all
# map to it (``tools/registry``); the binding is falsifiable by comparing the registry's mapping
# to this constant in a test, so a registry change reddens rather than silently widening the pass.
DOCUMENT_PASS_MODEL_ROLE: Final = "ingestion"  # noqa: S105 - a model role, not a secret

_log = get_logger("martes.llm")


def _refuse(reason_code: str) -> GatePassRefused:
    refusal = GatePassRefused(reason_code)
    m1_counter("llm_gate_pass_refused_count").add(reason_code=reason_code)
    _log.exception_event("gate_pass_refused", refusal, reason_code=reason_code)
    return refusal


@final
class GatePass(DaemonPass):
    """The run's gate pass. See the module docstring: only ``GatePassIssuer`` makes one."""

    pass_kind: ClassVar[str] = "GatePass"  # noqa: S105 - a pass kind, not a secret
    variant: ClassVar[str] = "RunGate"

    __slots__ = ("__weakref__", "_fixtures", "_payload", "_run_id")

    _run_id: str
    _payload: tuple[RequestDerived | str, ...]
    _fixtures: tuple[ShippedFixture, ...]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("GatePass is final")

    def __init__(
        self,
        *,
        run_id: str,
        payload: tuple[RequestDerived | str, ...] = (),
        fixtures: tuple[ShippedFixture, ...] = (),
        _mint: object = None,
    ) -> None:
        if _mint is not _MINT:
            raise TypeError("a GatePass is issued by C-02's GatePassIssuer only")
        if type(run_id) is not str or _RUN_ID.fullmatch(run_id) is None:
            raise ValueError("a GatePass is bound to a run id")
        if type(payload) is not tuple or len(payload) > MAX_PAYLOAD:
            raise ValueError("a GatePass carries at most 16 payload values")
        if type(fixtures) is not tuple or len(fixtures) > MAX_FIXTURES:
            raise ValueError("a GatePass carries at most 16 shipped fixtures")
        for value in payload:
            if type(value) is not str and type(value) is not RequestDerived:
                raise TypeError("a GatePass payload is RequestDerived or str values only")
        for part in fixtures:
            if type(part) is not ShippedFixture or package_content(part) is None:
                raise TypeError("a GatePass fixture is a shipped fixture of the package manifest")
        object.__setattr__(self, "_run_id", run_id)
        object.__setattr__(self, "_payload", payload)
        object.__setattr__(self, "_fixtures", fixtures)
        _MINTED.add(self)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("a GatePass is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("a GatePass is immutable")

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def payload(self) -> tuple[RequestDerived | str, ...]:
        return self._payload

    @property
    def fixtures(self) -> tuple[ShippedFixture, ...]:
        return self._fixtures

    @property
    def payload_class(self) -> PayloadClass:
        """A gate pass is the request's pass: its payload class is always ``request_derived``."""
        return "request_derived"

    @property
    def persist_text(self) -> PersistText:
        return "never"

    def carrying(
        self,
        *payload: RequestDerived | str,
        fixtures: tuple[ShippedFixture, ...] | None = None,
    ) -> GatePass:
        """A pass of the same run holding ``payload`` (and ``fixtures``) for one call."""
        if not gate_pass_minted(self):
            raise _refuse("gate_pass_not_minted")
        return GatePass(
            run_id=self._run_id,
            payload=tuple(payload),
            fixtures=self._fixtures if fixtures is None else tuple(fixtures),
            _mint=_MINT,
        )

    def __repr__(self) -> str:
        return f"GatePass(run={self._run_id}, payload={len(self._payload)})"

    def __reduce_ex__(self, protocol: object) -> Any:
        raise TypeError("a GatePass is never pickled or copied")

    def __copy__(self) -> Any:
        raise TypeError("a GatePass is never pickled or copied")

    def __deepcopy__(self, memo: object) -> Any:
        raise TypeError("a GatePass is never pickled or copied")


def gate_pass_minted(value: object) -> bool:
    """True only for a minted ``GatePass`` (exact type; one built around ``__init__`` is not)."""
    return type(value) is GatePass and value in _MINTED


def gate_pass_admitted(value: object) -> GatePass | None:
    """``value`` if it is a minted ``GatePass`` bound to the run in progress, else ``None``."""
    if not gate_pass_minted(value):
        return None
    assert isinstance(value, GatePass)  # noqa: S101 - narrowing for the type checker
    run_id = current_run_id()
    return value if run_id is not None and value.run_id == run_id else None


@final
class GatePassIssuer:
    """C-02's issuer of the run's ``GatePass``. One per run; ``issue`` at most once."""

    __slots__ = ("_issued", "_run_id")

    def __init__(self, *, run_id: str) -> None:
        if type(run_id) is not str or _RUN_ID.fullmatch(run_id) is None:
            raise ValueError("a gate pass issuer is bound to a run id")
        if current_run_id() != run_id:
            raise _refuse("gate_issuer_run_mismatch")
        self._run_id = run_id
        self._issued = False

    def issue(
        self, *, layer1_passed: bool, reply: ClassifierReply, decision: PolicyDecision
    ) -> GatePass:
        """The run's ``GatePass``, only when both layers passed (see the module docstring)."""
        if layer1_passed is not True:
            raise _refuse("gate_layer1_not_passed")
        if not reply_minted(reply) or reply.run_id != self._run_id:
            raise _refuse("gate_reply_not_from_this_run")
        if type(decision) is not PolicyDecision or decision.category != ALLOW:
            raise _refuse("gate_layer2_not_allow")
        if current_run_id() != self._run_id:
            raise _refuse("gate_issuer_run_mismatch")
        if self._issued:
            raise _refuse("gate_pass_already_issued")
        self._issued = True
        # The registry event ``gate.pass_issued``: its counter carries the ``layers`` label; the
        # log line carries none until martes.log/1 admits it (S-31g).
        m1_counter("gate_pass_issued_count").add(layers="layer1_and_classifier")
        _log.info("gate_pass_issued")
        return GatePass(run_id=self._run_id, _mint=_MINT)


@final
class DocumentPass(DaemonPass):
    """One admitted document row's pass, minted only by ``DocumentIssuer`` (S88; 9c §1).

    The document lane has no request text to judge — the classifier's ``private_access`` category
    names a local file path — so its authorization basis is the admitted inbox row itself, after
    the same egress predicate that guards every paper-derived call. A ``DocumentPass`` binds the
    run and the row's ``document_id`` and carries per-call ``str`` payloads. It deliberately
    carries **no** request-derived value (refused by type, unlike ``GatePass``), no fixtures, no
    bytes, no publication id and no prompt id: a document run makes many calls under several
    prompts, and the publication id is a pure function of ``document_id``.
    """

    pass_kind: ClassVar[str] = "DocumentPass"  # noqa: S105 - a pass kind, not a secret
    variant: ClassVar[str] = "DocumentRun"

    __slots__ = ("__weakref__", "_document_id", "_payload", "_run_id")

    _run_id: str
    _document_id: str
    _payload: tuple[str, ...]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("DocumentPass is final")

    def __init__(
        self,
        *,
        run_id: str,
        document_id: str,
        payload: tuple[str, ...] = (),
        _mint: object = None,
    ) -> None:
        if _mint is not _MINT:
            raise TypeError("a DocumentPass is minted by the document issuer only")
        if type(run_id) is not str or _RUN_ID.fullmatch(run_id) is None:
            raise ValueError("a DocumentPass is bound to a run id")
        if not valid_document_id(document_id):
            raise ValueError("a DocumentPass is bound to an admitted document id")
        if type(payload) is not tuple or len(payload) > MAX_PAYLOAD:
            raise ValueError("a DocumentPass carries at most 16 payload values")
        for value in payload:
            if type(value) is not str:
                raise TypeError("a DocumentPass payload is str values only")
        object.__setattr__(self, "_run_id", run_id)
        object.__setattr__(self, "_document_id", document_id)
        object.__setattr__(self, "_payload", payload)
        _DOCUMENT_MINTED.add(self)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("a DocumentPass is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("a DocumentPass is immutable")

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def document_id(self) -> str:
        return self._document_id

    @property
    def payload(self) -> tuple[str, ...]:
        return self._payload

    @property
    def payload_class(self) -> PayloadClass:
        """The payload is paper-derived text (``PayloadClass`` admits ``paper``)."""
        return "paper"

    @property
    def persist_text(self) -> PersistText:
        """G1 D1: no paper text in any log, span, audit row or run result."""
        return "never"

    def carrying(self, *payload: str) -> DocumentPass:
        """A pass of the same run and document holding ``payload`` for one call."""
        if not document_pass_minted(self):
            raise TypeError("a DocumentPass is minted by the document issuer only")
        return DocumentPass(
            run_id=self._run_id,
            document_id=self._document_id,
            payload=tuple(payload),
            _mint=_MINT,
        )

    def __repr__(self) -> str:
        # ``document_id`` is a digest-derived id, never content.
        return f"DocumentPass(run={self._run_id}, document={self._document_id})"

    def __reduce_ex__(self, protocol: object) -> Any:
        raise TypeError("a DocumentPass is never pickled or copied")

    def __copy__(self) -> Any:
        raise TypeError("a DocumentPass is never pickled or copied")

    def __deepcopy__(self, memo: object) -> Any:
        raise TypeError("a DocumentPass is never pickled or copied")


@final
class RenderPass(DaemonPass):
    """One rendered page image under the run's ``RenderIssuer``. See the module docstring."""

    pass_kind: ClassVar[str] = "RenderPass"  # noqa: S105 - a pass kind, not a secret
    variant: ClassVar[str] = "PageRender"

    __slots__ = (
        "__weakref__",
        "_image",
        "_image_sha256",
        "_page",
        "_page_id",
        "_page_number",
        "_prompt_id",
        "_prompt_input",
        "_publication_id",
        "_role",
        "_run_id",
    )

    _run_id: str
    _publication_id: str
    _page: int
    _page_id: str
    _page_number: int
    _image: bytes
    _image_sha256: str
    _prompt_input: str
    _role: str
    _prompt_id: str

    def __init_subclass__(cls, **kwargs: Any) -> None:
        raise TypeError("RenderPass is final")

    def __init__(
        self,
        *,
        run_id: str,
        publication_id: str,
        page: int,
        page_id: str,
        page_number: int,
        image: bytes,
        image_sha256: str,
        prompt_input: str,
        role: str,
        prompt_id: str,
        _mint: object = None,
    ) -> None:
        if _mint is not _MINT:
            raise TypeError("a RenderPass is minted by C-02's RenderIssuer only")
        if type(run_id) is not str or _RUN_ID.fullmatch(run_id) is None:
            raise ValueError("a RenderPass is bound to a run id")
        if type(publication_id) is not str or not publication_id:
            raise ValueError("a RenderPass is bound to a publication id")
        if type(page) is not int or page < 1:
            raise ValueError("a RenderPass is bound to a page")
        if type(page_number) is not int or page_number < 1:
            raise ValueError("a RenderPass is bound to a page number")
        if type(page_id) is not str or _PAGE_ID.fullmatch(page_id) is None:
            raise ValueError("a RenderPass page id is a page id")
        if type(image) is not bytes or not image:
            raise TypeError("a RenderPass carries PNG bytes")
        if len(image) > MAX_IMAGE_BYTES:
            raise ValueError("a RenderPass image is at most 8 MiB")
        if not image.startswith(_PNG_MAGIC):
            raise ValueError("a RenderPass image is a PNG")
        if type(image_sha256) is not str or hashlib.sha256(image).hexdigest() != image_sha256:
            raise ValueError("a RenderPass image hash is the sha256 of its bytes")
        if type(prompt_input) is not str or prompt_input != transcription_input(
            page_id, page_number
        ):
            raise ValueError("a RenderPass prompt input is the transcription document")
        if type(role) is not str or not role:
            raise ValueError("a RenderPass is bound to a role")
        if type(prompt_id) is not str or not prompt_id:
            raise ValueError("a RenderPass is bound to a prompt id")
        object.__setattr__(self, "_run_id", run_id)
        object.__setattr__(self, "_publication_id", publication_id)
        object.__setattr__(self, "_page", page)
        object.__setattr__(self, "_page_id", page_id)
        object.__setattr__(self, "_page_number", page_number)
        object.__setattr__(self, "_image", image)
        object.__setattr__(self, "_image_sha256", image_sha256)
        object.__setattr__(self, "_prompt_input", prompt_input)
        object.__setattr__(self, "_role", role)
        object.__setattr__(self, "_prompt_id", prompt_id)
        _RENDER_MINTED.add(self)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("a RenderPass is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("a RenderPass is immutable")

    @property
    def run_id(self) -> str:
        return self._run_id

    @property
    def publication_id(self) -> str:
        return self._publication_id

    @property
    def page(self) -> int:
        return self._page

    @property
    def page_id(self) -> str:
        return self._page_id

    @property
    def page_number(self) -> int:
        return self._page_number

    @property
    def image(self) -> bytes:
        return self._image

    @property
    def image_sha256(self) -> str:
        return self._image_sha256

    @property
    def prompt_input(self) -> str:
        return self._prompt_input

    @property
    def role(self) -> str:
        return self._role

    @property
    def prompt_id(self) -> str:
        return self._prompt_id

    @property
    def payload_class(self) -> PayloadClass:
        """A rendered page is paper content, not the request's text (IO-R8-E3)."""
        return "paper"

    @property
    def persist_text(self) -> PersistText:
        """A page image is never persisted as call text (IO-R8-E3)."""
        return "never"

    def __repr__(self) -> str:
        # Neither the prompt document nor the image is printed (SEC-R8-9).
        return f"RenderPass(run={self._run_id}, page={self._page})"

    def __reduce_ex__(self, protocol: object) -> Any:
        raise TypeError("a RenderPass is never pickled or copied")

    def __copy__(self) -> Any:
        raise TypeError("a RenderPass is never pickled or copied")

    def __deepcopy__(self, memo: object) -> Any:
        raise TypeError("a RenderPass is never pickled or copied")


def render_pass_minted(value: object) -> bool:
    """True only for a minted ``RenderPass`` (exact type; one built around ``__init__`` is not)."""
    return type(value) is RenderPass and value in _RENDER_MINTED


def render_pass_admitted(value: object) -> RenderPass | None:
    """``value`` if it is a minted ``RenderPass`` bound to the run in progress, else ``None``."""
    if not render_pass_minted(value):
        return None
    assert isinstance(value, RenderPass)  # noqa: S101 - narrowing for the type checker
    run_id = current_run_id()
    return value if run_id is not None and value.run_id == run_id else None


def document_pass_minted(value: object) -> bool:
    """True only for a minted ``DocumentPass`` (exact type; built around ``__init__`` is not)."""
    return type(value) is DocumentPass and value in _DOCUMENT_MINTED


def document_pass_admitted(value: object) -> DocumentPass | None:
    """``value`` if it is a minted ``DocumentPass`` bound to the run in progress, else ``None``."""
    if not document_pass_minted(value):
        return None
    assert isinstance(value, DocumentPass)  # noqa: S101 - narrowing for the type checker
    run_id = current_run_id()
    return value if run_id is not None and value.run_id == run_id else None


def admitted_pass_for_row(value: object, row: InboxJob) -> GatePass | DocumentPass | None:
    """The run's pass that matches ``row``'s kind, or ``None`` (the one mutual-exclusion rule).

    A row with no ``document_origin`` is a DOI row and admits an admitted ``GatePass``. A row with
    a ``document_origin`` admits only an admitted ``DocumentPass`` minted for the same
    ``document_id``. A present-but-malformed origin is refused (``None``) before any attribute of
    it is read, the same guard ``oa_egress_allowed`` runs, so a ``model_construct`` row refuses
    instead of raising ``AttributeError``.
    """
    origin = row.document_origin
    if origin is None:
        return gate_pass_admitted(value)
    if type(origin) is not DocumentOrigin:
        return None
    pass_ = document_pass_admitted(value)
    if pass_ is None or pass_.document_id != origin.document_id:
        return None
    return pass_


class RenderMinter(Protocol):
    """What the vision transcriber needs of C-02: one mint of a page's ``RenderPass``."""

    def rendering(
        self,
        *,
        publication_id: str,
        page: int,
        page_number: int,
        image: bytes,
        page_id: str,
        role: str,
        prompt_id: str,
    ) -> RenderPass: ...


@final
class RenderIssuer:
    """C-02's issuer of a run's ``RenderPass``. Holds its run id only — no gate issuer, no issue.

    It mints directly through the private ``_MINT`` and re-derives every identity it refuses on:
    ``image_sha256 = sha256(image)``, ``prompt_input = transcription_input(page_id, page_number)``,
    and the page id, which must equal ``page_id_for(publication_id, page, image_sha256)``. The
    ``publication_id`` is a ``rendering()`` argument (S85; 8e §6), not a constructor argument, so
    one issuer serves every publication the run admits. It is a distinct type rather than a view
    over ``GatePassIssuer``: a wrapper would leave ``issue`` reachable through ``__self__``,
    ``__closure__``, ``vars`` or pickle (8d §A).
    """

    __slots__ = ("_run_id",)

    _run_id: str

    def __init__(self, *, run_id: str) -> None:
        if type(run_id) is not str or _RUN_ID.fullmatch(run_id) is None:
            raise ValueError("a render issuer is bound to a run id")
        if current_run_id() != run_id:
            raise GatePassRefused("render_issuer_run_mismatch")
        object.__setattr__(self, "_run_id", run_id)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("a RenderIssuer is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("a RenderIssuer is immutable")

    def rendering(
        self,
        *,
        publication_id: str,
        page: int,
        page_number: int,
        image: bytes,
        page_id: str,
        role: str,
        prompt_id: str,
    ) -> RenderPass:
        """Mint the run's ``RenderPass`` for one page, or refuse (see the class docstring)."""
        if type(image) is not bytes:
            raise TypeError("a RenderPass image is bytes")
        image_sha256 = hashlib.sha256(image).hexdigest()
        # The load-bearing check (F92, SEC-R8-15): a shape-valid page id that does not
        # re-derive from (publication, page, image) names an image this page is not.
        if page_id != page_id_for(publication_id, page, image_sha256):
            raise ValueError("render_page_id_unresolved")
        prompt_input = transcription_input(page_id, page_number)
        return RenderPass(
            run_id=self._run_id,
            publication_id=publication_id,
            page=page,
            page_id=page_id,
            page_number=page_number,
            image=image,
            image_sha256=image_sha256,
            prompt_input=prompt_input,
            role=role,
            prompt_id=prompt_id,
            _mint=_MINT,
        )

    def __reduce_ex__(self, protocol: object) -> Any:
        raise TypeError("a RenderIssuer is never pickled or copied")

    def __copy__(self) -> Any:
        raise TypeError("a RenderIssuer is never pickled or copied")

    def __deepcopy__(self, memo: object) -> Any:
        raise TypeError("a RenderIssuer is never pickled or copied")


@final
class DocumentIssuer:
    """C-02's issuer of a run's ``DocumentPass``. Holds its run id only — no gate issuer, no issue.

    Mirrors ``RenderIssuer`` on every structural point: immutable, copy/pickle-refusing, and no
    reachable ``GatePassIssuer`` (so a caller holding it cannot reach layer 1's ``layer1_passed=``
    argument). ``admitting`` takes the admitted inbox row and nothing else: its one parameter is
    an ``InboxJob``, so no request text can reach the mint. The refusals, in order:

    * a non-``InboxJob`` is a ``TypeError``;
    * an issuer whose run is not the run in progress refuses ``document_issuer_run_mismatch``;
    * a second mint in one run refuses ``document_pass_already_issued``;
    * a row that is not a document row refuses ``document_pass_row_not_document`` — the kind
      check runs **before** the egress predicate, so a DOI row is never read for a document id;
    * ``require_oa_egress(row)`` is the mint predicate: the same decision that guards every
      paper-derived call, by identity, so a refused mint increments ``oa_egress_refused_count``
      and raises the exit-6 ``OaEgressRefused`` rather than a silent, uncounted refusal.
    """

    __slots__ = ("_issued", "_run_id")

    _run_id: str
    _issued: bool

    def __init__(self, *, run_id: str) -> None:
        if type(run_id) is not str or _RUN_ID.fullmatch(run_id) is None:
            raise ValueError("a document issuer is bound to a run id")
        if current_run_id() != run_id:
            raise DocumentPassRefused("document_issuer_run_mismatch")
        object.__setattr__(self, "_run_id", run_id)
        object.__setattr__(self, "_issued", False)

    def __setattr__(self, name: str, value: object) -> NoReturn:
        raise AttributeError("a DocumentIssuer is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("a DocumentIssuer is immutable")

    def admitting(self, row: InboxJob) -> DocumentPass:
        """Mint the run's ``DocumentPass`` for ``row``, or refuse (see the class docstring)."""
        if type(row) is not InboxJob:
            raise TypeError("a DocumentPass is minted from an InboxJob row only")
        if current_run_id() != self._run_id:
            raise DocumentPassRefused("document_issuer_run_mismatch")
        if self._issued:
            raise DocumentPassRefused("document_pass_already_issued")
        origin = row.document_origin
        if type(origin) is not DocumentOrigin:
            raise DocumentPassRefused("document_pass_row_not_document")
        require_oa_egress(row)
        object.__setattr__(self, "_issued", True)
        return DocumentPass(
            run_id=self._run_id, document_id=origin.document_id, _mint=_MINT
        )

    def __reduce_ex__(self, protocol: object) -> Any:
        raise TypeError("a DocumentIssuer is never pickled or copied")

    def __copy__(self) -> Any:
        raise TypeError("a DocumentIssuer is never pickled or copied")

    def __deepcopy__(self, memo: object) -> Any:
        raise TypeError("a DocumentIssuer is never pickled or copied")
