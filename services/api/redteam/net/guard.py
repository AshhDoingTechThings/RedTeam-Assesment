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
