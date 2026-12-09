"""Reconnaissance engine: bounded, same-scope crawl plus well-known metadata and API specification discovery."""
from __future__ import annotations

import json
import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlsplit

from redteam.integrations.base import (
    EvidenceItem,
    NormalizedFinding,
    SurfaceObservation,
    ToolAdapter,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.net.control import AssessmentCancelled, BudgetExhausted, TargetRateLimited
from redteam.net.http import HttpExchange
from redteam.policy.catalog import Mode
from redteam.scope.guard import ScopeViolation

API_SPEC_PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs", "/api/openapi.json",
                  "/swagger/v1/swagger.json", "/.well-known/openapi.json")
WELL_KNOWN = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
TECH_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator", "via")
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|mp4|mp3|pdf|zip|gz|css|map)$", re.I)


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict[str, str]] = []
        self.generator = ""
        self.scripts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""), "method": (a.get("method") or "GET").upper()})
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content", "")[:120]
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "link" and a.get("href") and "alternate" in a.get("rel", ""):
            self.links.append(a["href"])
