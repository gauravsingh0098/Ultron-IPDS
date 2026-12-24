"""Shared fail-closed IP/network protection policy helpers."""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable


def is_protected_address(
    value: str,
    networks: Iterable[str],
    *,
    fail_closed: bool = True,
) -> bool:
    """Return whether an IP belongs to a protected network.

    IPv4-mapped IPv6 addresses are checked against both their IPv6 and IPv4
    representations. Invalid addresses fail closed by default.
    """
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return fail_closed

    candidates = [address]
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        candidates.append(mapped)

    try:
        configured = (networks,) if isinstance(networks, str) else tuple(networks or ())
    except (TypeError, RuntimeError):
        return fail_closed

    for raw_network in configured:
        try:
            network = (
                raw_network
                if isinstance(raw_network, (ipaddress.IPv4Network, ipaddress.IPv6Network))
                else ipaddress.ip_network(str(raw_network), strict=False)
            )
        except ValueError:
            # Invalid policy entries are ignored; they cannot authorize a block.
            continue
        if any(
            candidate.version == network.version and candidate in network
            for candidate in candidates
        ):
            return True
    return False


def is_public_unicast_address(value: str) -> bool:
    """Return True only for globally routable unicast IP addresses."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError:
        return False
    return (
        address.is_global
        and not address.is_multicast
        and not address.is_unspecified
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_reserved
    )
