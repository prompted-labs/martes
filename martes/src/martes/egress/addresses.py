"""The refused address set (design T-4 "Refused address set"; C-04).

An address is refused if it falls in any range of the versioned table, or if ``ipaddress``
reports ``is_global`` false. **The table is the authority**: ``is_global`` alone is not enough,
because it reports several special-purpose and multicast ranges as global (research pack S-01
item 1: 100:0:0:1::/64, 5f00::/16, 192.88.99.0/24, 224.0.0.0/4, ff00::/8 and others), and its
answers have changed between Python patch releases. The table is checked first, so a listed
range is refused whatever the running interpreter says.

IPv6 forms that embed an IPv4 address (the five named prefixes) are unwrapped, and the embedded
address is re-checked against the same set. An address is refused if either the IPv6 form or
any embedded IPv4 address is refused.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Final

__all__ = [
    "EMBEDDED_FORM_UNWRAPPERS",
    "IPAddress",
    "REASON_EMBEDDED",
    "REASON_NOT_GLOBAL",
    "REASON_TABLE",
    "RefusedAddressSet",
    "embedded_ipv4",
    "parse_address",
]

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

REASON_TABLE: Final = "address_in_refused_range"
REASON_NOT_GLOBAL: Final = "address_not_global"
REASON_EMBEDDED: Final = "embedded_ipv4_refused"


def _last_32(address: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    return (ipaddress.IPv4Address(int(address) & 0xFFFFFFFF),)


def _rfc6052_48(address: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    # RFC 6052 section 2.2, /48 prefix: IPv4 bits 48-63 and 72-87 (bits 64-71 are "u").
    packed = address.packed
    return (ipaddress.IPv4Address(packed[6:8] + packed[9:11]),)


def _sixtofour(address: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    embedded = address.sixtofour
    return () if embedded is None else (embedded,)


def _teredo(address: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    pair = address.teredo
    return () if pair is None else pair  # (server, client): both are checked


def _mapped(address: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    embedded = address.ipv4_mapped
    return () if embedded is None else (embedded,)


# The five named embedded forms and how each one carries its IPv4 address. A policy that names
# any other embedded form is invalid: code that cannot unwrap a form must not claim to.
_Unwrapper = Callable[[ipaddress.IPv6Address], tuple[ipaddress.IPv4Address, ...]]
EMBEDDED_FORM_UNWRAPPERS: Final[dict[ipaddress.IPv6Network, _Unwrapper]] = {
    ipaddress.IPv6Network("::ffff:0:0/96"): _mapped,
    ipaddress.IPv6Network("64:ff9b::/96"): _last_32,
    ipaddress.IPv6Network("64:ff9b:1::/48"): _rfc6052_48,
    ipaddress.IPv6Network("2002::/16"): _sixtofour,
    ipaddress.IPv6Network("2001::/32"): _teredo,
}


def parse_address(text: str) -> IPAddress:
    """An IP literal (no brackets, no zone id). Raises ``ValueError`` for anything else."""
    if not isinstance(text, str) or "%" in text:
        raise ValueError("not an IP literal")
    return ipaddress.ip_address(text)


def embedded_ipv4(
    address: ipaddress.IPv6Address, forms: Iterable[ipaddress.IPv6Network]
) -> tuple[ipaddress.IPv4Address, ...]:
    """Every IPv4 address ``address`` embeds under any of ``forms``."""
    found: list[ipaddress.IPv4Address] = []
    for form in forms:
        if address in form:
            found.extend(EMBEDDED_FORM_UNWRAPPERS[form](address))
    return tuple(found)


@dataclass(frozen=True)
class RefusedAddressSet:
    """The refused set: table ranges first, then ``is_global``, then embedded IPv4 forms."""

    ipv4: tuple[ipaddress.IPv4Network, ...]
    ipv6: tuple[ipaddress.IPv6Network, ...]
    embedded_ipv4_forms: tuple[ipaddress.IPv6Network, ...]

    def __post_init__(self) -> None:
        if not self.ipv4 or not self.ipv6:
            raise ValueError("the refused address table cannot be empty")
        for form in self.embedded_ipv4_forms:
            if form not in EMBEDDED_FORM_UNWRAPPERS:
                raise ValueError("an embedded IPv4 form this code cannot unwrap")

    def refusal_reason(self, address: IPAddress) -> str | None:
        """Why ``address`` is refused, or ``None`` if it is admissible."""
        if isinstance(address, ipaddress.IPv4Address):
            if any(address in net for net in self.ipv4):
                return REASON_TABLE
            return None if address.is_global else REASON_NOT_GLOBAL
        bare = ipaddress.IPv6Address(int(address))  # drop any zone id before matching
        if any(bare in net for net in self.ipv6):
            return REASON_TABLE
        for inner in embedded_ipv4(bare, self.embedded_ipv4_forms):
            if self.refusal_reason(inner) is not None:
                return REASON_EMBEDDED
        return None if bare.is_global else REASON_NOT_GLOBAL

    def is_refused(self, address: IPAddress) -> bool:
        return self.refusal_reason(address) is not None

    def first_refusal(self, answers: Iterable[IPAddress]) -> str | None:
        """The refusal reason of the first refused answer, or ``None`` if every one is admitted.

        A name is admitted only if **every** DNS answer is admissible: one refused answer
        refuses the name, so a resolver cannot steer a later connection to it.
        """
        for answer in answers:
            reason = self.refusal_reason(answer)
            if reason is not None:
                return reason
        return None
