"""Tool registry: the closed set of capabilities agents may request. Unknown tool names are rejected."""
from __future__ import annotations

from functools import lru_cache

from redteam.integrations.base import ToolAdapter
from redteam.integrations.external.code_scanners import GitleaksAdapter, SemgrepAdapter, TrivyAdapter
from redteam.integrations.external.network_scanner import NmapAdapter
from redteam.integrations.external.tls_scanner import TestSSLAdapter
from redteam.integrations.external.web_scanners import NucleiAdapter, PlaywrightAdapter, ZapAdapter
from redteam.integrations.native.access_control import AccessControlEngine
from redteam.integrations.native.api_security import ApiSecurityEngine
from redteam.integrations.native.cloud_aws import AwsCloudAuditEngine
from redteam.integrations.native.database_audit import DatabaseAuditEngine
from redteam.integrations.native.discovery import DiscoveryEngine
from redteam.integrations.native.exposure import ExposureEngine
from redteam.integrations.native.public_intel import PublicIntelEngine
from redteam.integrations.native.session_invalidation import SessionInvalidationEngine
from redteam.integrations.native.web_config import WebConfigEngine


class ToolRegistry:
    def __init__(self, adapters: list[ToolAdapter]):
        self._adapters = {a.metadata.name: a for a in adapters}

    def get(self, name: str) -> ToolAdapter:
        if name not in self._adapters:
            raise KeyError(f"tool {name!r} is not registered")
        return self._adapters[name]

    def all(self) -> list[ToolAdapter]:
        return list(self._adapters.values())

    def for_category(self, category: str) -> list[ToolAdapter]:
        return [a for a in self._adapters.values() if category in a.metadata.categories]

    def register(self, adapter: ToolAdapter) -> None:
        self._adapters[adapter.metadata.name] = adapter


@lru_cache
def get_registry() -> ToolRegistry:
    return ToolRegistry([
        DiscoveryEngine(), WebConfigEngine(), ExposureEngine(), ApiSecurityEngine(), AccessControlEngine(),
        SessionInvalidationEngine(), DatabaseAuditEngine(), AwsCloudAuditEngine(), SemgrepAdapter(),
        TrivyAdapter(), GitleaksAdapter(), NucleiAdapter(), ZapAdapter(), PlaywrightAdapter(), PublicIntelEngine(),
        TestSSLAdapter(), NmapAdapter(),
    ])
