"""Input validation and network scope authorization helpers."""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable


class ScopeValidationError(ValueError):
    """Raised when a target IP or CIDR fails validation or scope checks."""


def validate_cidr(cidr: str, min_prefix_len: int = 16) -> ipaddress.IPv4Network:
    """Validate an IPv4 CIDR string and enforce a safe minimum prefix length.

    Rejects malformed strings, IPv6 (for this IPv4 discovery engine), and overly
    broad ranges (prefix length < min_prefix_len, e.g. 0.0.0.0/0 or /8).
    """
    if not cidr or not isinstance(cidr, str):
        raise ScopeValidationError("CIDR must be a non-empty string.")

    cleaned = cidr.strip()
    try:
        network = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ScopeValidationError(f"Invalid CIDR notation '{cleaned}': {exc}") from exc

    if not isinstance(network, ipaddress.IPv4Network):
        raise ScopeValidationError("Only IPv4 CIDR ranges are supported.")

    if network.prefixlen < min_prefix_len:
        raise ScopeValidationError(
            f"Network range '/{network.prefixlen}' is too broad; minimum prefix length is /{min_prefix_len}."
        )

    if network.is_multicast or network.is_unspecified:
        raise ScopeValidationError(
            f"Multicast or unspecified network '{network}' cannot be scanned."
        )

    return network


def is_target_in_authorized_scope(
    target_cidr: str, authorized_cidrs: Iterable[str]
) -> bool:
    """Return True if target_cidr is a subnet of at least one authorized CIDR."""
    target_net = validate_cidr(target_cidr)
    for auth_cidr in authorized_cidrs:
        try:
            auth_net = ipaddress.ip_network(auth_cidr.strip(), strict=False)
        except ValueError:
            continue
        if isinstance(auth_net, ipaddress.IPv4Network) and target_net.subnet_of(auth_net):
            return True
    return False


def sanitize_filename(name: str, fallback: str = "export") -> str:
    """Sanitize a filename to prevent path traversal or invalid characters."""
    if not name:
        return fallback
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip())
    cleaned = cleaned.strip("._")
    return cleaned or fallback
