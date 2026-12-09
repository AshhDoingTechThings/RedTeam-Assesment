"""SSRF / internal-network guard.

Every outbound connection made on behalf of an assessment resolves the hostname here first. All resolved
addresses must be public unless the scope policy explicitly lists a private CIDR (a separately configured
private assessment integration). The caller then connects to the *validated IP* (DNS pinning) so a
rebinding resolver cannot swap the address between check and use.
"""
from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from dataclasses import dataclass

import dns.exception
import dns.resolver

from redteam.config import get_settings

# Always blocked, even when a policy allows private networks: cloud metadata endpoints.
METADATA_ADDRESSES = {
    ipaddress.ip_address("169.254.169.254"),  # AWS/GCP/Azure/OpenStack IMDS
    ipaddress.ip_address("169.254.170.2"),  # ECS task metadata
    ipaddress.ip_address("100.100.100.200"),  # Alibaba
    ipaddress.ip_address("fd00:ec2::254"),  # AWS IMDS IPv6
}
METADATA_HOSTNAMES = {"metadata.google.internal", "metadata", "instance-data", "metadata.azure.internal"}

EXTRA_BLOCKED_NETS = [
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT / shared address space
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),  # benchmarking
    ipaddress.ip_network("64:ff9b::/96"),  # NAT64 may map to private v4
]


class BlockedDestination(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ResolvedTarget:
    hostname: str
    addresses: tuple[str, ...]

    @property
    def pinned(self) -> str:
        return self.addresses[0]


def _parse_networks(cidrs: Iterable[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for c in cidrs:
        nets.append(ipaddress.ip_network(str(c).strip(), strict=False))
    return nets


def classify_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Return a reason string if the address is non-public, else None."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return classify_ip(ip.ipv4_mapped)
    if ip in METADATA_ADDRESSES:
        return "cloud metadata endpoint"
    if ip.is_loopback:
        return "loopback address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_reserved:
        return "reserved address"
    if ip.is_private:
        return "private address"
    for net in EXTRA_BLOCKED_NETS:
        if ip.version == net.version and ip in net:
            return f"non-public range {net}"
    if not ip.is_global:
        return "non-global address"
    return None


def check_ip(ip_str: str, private_cidrs: Iterable[str] = ()) -> None:
    ip = ipaddress.ip_address(ip_str)
    if ip in METADATA_ADDRESSES or (
        isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped and ip.ipv4_mapped in METADATA_ADDRESSES
    ):
        raise BlockedDestination(f"{ip_str} is a cloud metadata endpoint")
    reason = classify_ip(ip)
    if reason is None:
        return
    nets = _parse_networks(private_cidrs)
    effective = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped else ip
    if any(effective.version == n.version and effective in n for n in nets):
        return
    if get_settings().allow_private_targets_globally and reason in ("private address", "loopback address"):
        return
    raise BlockedDestination(f"{ip_str} is a {reason} and is not covered by an approved private integration")
