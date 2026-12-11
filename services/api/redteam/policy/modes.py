"""Assessment operating modes: two independent axes, each with its own server-side permission policy.

Authorization scope - what the platform is ALLOWED to do:
* ``external_discovery`` - public attack-surface intelligence about a target whose ownership has *not* been proven.
  Only passive, non-invasive engines that make ordinary public requests (or query public data sources) may run:
  no test identities, no authenticated data, no probing for sensitive files, no intrusive or safe-active testing,
  no approvals that could escalate, robots.txt honoured, low request budget, private networks never reachable.
  Findings can be observations or indicators; they can never be "confirmed". (Legacy name: ``external_black_box``.)
* ``authorized_adversarial`` - penetration testing of owner-verified assets under a signed authorization record:
  active and (with human approval) intrusive testing within the record's scope, categories, limits and expiry.
  (Legacy name: ``authorized_full``.)

Knowledge mode - how much INTERNAL information the agents are given:
* ``black_box`` - nothing privileged: no test identities, no source code, no internal credentials. In an authorized
  engagement this still permits active external penetration testing (scanning, injection validation, access-control
  testing of unauthenticated surfaces): absence of internal knowledge never disables authorized testing.
* ``grey_box`` - owner-provided test identities and documentation (authenticated and authorization testing).
* ``white_box`` - additionally source code and internal integration credentials (code, database, cloud audits).

The axes are independent except that External Discovery is always Black Box (nothing internal can be supplied for a
target nobody has authorized). Rules are enforced by the API (assessment creation), the policy engine (every task),
the job signer and again by scanner workers (every signed job), so neither the UI nor the AI planner can move work
from one mode to the other."""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from redteam.policy.catalog import CATEGORIES, Mode


class AssessmentMode(StrEnum):
    """Legacy single-axis name, kept for stored records and API compatibility: it maps 1:1 to the scope."""

    external_black_box = "external_black_box"
    authorized_full = "authorized_full"


class AuthorizationScope(StrEnum):
    external_discovery = "external_discovery"
    authorized_adversarial = "authorized_adversarial"


class KnowledgeMode(StrEnum):
    black_box = "black_box"
    grey_box = "grey_box"
    white_box = "white_box"


SCOPE_FOR_MODE = {AssessmentMode.external_black_box: AuthorizationScope.external_discovery,
                  AssessmentMode.authorized_full: AuthorizationScope.authorized_adversarial}
MODE_FOR_SCOPE = {v: k for k, v in SCOPE_FOR_MODE.items()}
KNOWLEDGE_RANK = {KnowledgeMode.black_box: 0, KnowledgeMode.grey_box: 1, KnowledgeMode.white_box: 2}
# Minimum knowledge a category needs because it consumes internal information. Every other category (including
# active and intrusive external testing) is available to an authorized Black Box engagement.
CATEGORY_MIN_KNOWLEDGE: dict[str, KnowledgeMode] = {
    "authz.access_control": KnowledgeMode.grey_box,  # owner-provided test identities and canaries
    "data.exposure": KnowledgeMode.grey_box,
    "auth.session_invalidation": KnowledgeMode.grey_box,
    "code.sast": KnowledgeMode.white_box,  # source code
    "code.secrets": KnowledgeMode.white_box,
    "code.dependencies": KnowledgeMode.white_box,
    "db.config_audit": KnowledgeMode.white_box,  # internal database credentials
    "cloud.config_audit": KnowledgeMode.white_box,  # internal cloud credentials
}
KNOWLEDGE_LABELS = {KnowledgeMode.black_box: "Black Box", KnowledgeMode.grey_box: "Grey Box",
                    KnowledgeMode.white_box: "White Box"}
SCOPE_LABELS = {AuthorizationScope.external_discovery: "External Discovery",
                AuthorizationScope.authorized_adversarial: "Authorized Adversarial Testing"}


def parse_scope(value: str | None) -> AuthorizationScope:
    """Accepts the scope or its legacy assessment_mode name; missing means authorized (pre-mode records)."""
    if value in (None, ""):
        return AuthorizationScope.authorized_adversarial
    if value in AssessmentMode.__members__:
        return SCOPE_FOR_MODE[AssessmentMode(value)]
    return AuthorizationScope(value)


def parse_knowledge(value: str | None) -> KnowledgeMode:
    return KnowledgeMode(value) if value else KnowledgeMode.black_box


def infer_knowledge(categories: list[str], identity_count: int) -> KnowledgeMode:
    """Knowledge level implied by what an assessment uses (backward compatibility for callers that do not say)."""
    need = max((KNOWLEDGE_RANK[CATEGORY_MIN_KNOWLEDGE[c]] for c in categories if c in CATEGORY_MIN_KNOWLEDGE),
               default=0)
    if identity_count:
        need = max(need, 1)
    return next(k for k, r in KNOWLEDGE_RANK.items() if r == need)


def knowledge_violations(knowledge: str | KnowledgeMode | None, *, category: str | None = None,
                         identity_count: int = 0, secrets: bool = False) -> list[str]:
    k = parse_knowledge(knowledge)
    out: list[str] = []
    label = KNOWLEDGE_LABELS[k]
    need = CATEGORY_MIN_KNOWLEDGE.get(category or "")
    if need is not None and KNOWLEDGE_RANK[need] > KNOWLEDGE_RANK[k]:
        out.append(f"{category} needs {KNOWLEDGE_LABELS[need]} knowledge; this is a {label} assessment")
    if identity_count and k == KnowledgeMode.black_box:
        out.append("test identities are internal knowledge: not available in a Black Box assessment")
    if secrets and k != KnowledgeMode.white_box:
        out.append(f"internal integration credentials are White Box knowledge; this is a {label} assessment")
    return out


def combination_problems(scope: str | AuthorizationScope | None, knowledge: str | KnowledgeMode | None) -> list[str]:
    if parse_scope(scope) == AuthorizationScope.external_discovery and parse_knowledge(knowledge) != KnowledgeMode.black_box:
        return ["External Discovery is always Black Box: internal knowledge requires an authorized engagement"]
    return []


@dataclass(frozen=True)
class ModePolicy:
    mode: AssessmentMode
    label: str
    allowed_categories: frozenset[str] | None  # None: any category the authorization covers
    allowed_tools: frozenset[str] | None
    max_test_mode: Mode
    identities_allowed: bool
    requires_authorization: bool
    approvals_allowed: bool
    max_requests_per_second: float | None
    max_requests_total: int | None
    max_concurrency: int | None
    respect_robots: bool
    max_verification: str  # strongest verification level a finding may carry
    allowed_exposure_classes: frozenset[str] | None


BLACK_BOX_CATEGORIES = frozenset({
    "recon.discovery", "web.headers", "public.dns", "public.tls", "public.ct", "public.js_assets",
    "public.exposure_indicators", "intel.advisories",
})
BLACK_BOX_TOOLS = frozenset({"rt-discovery", "rt-web-config", "rt-public-intel"})
# Authenticated access, synthetic-data canaries, approvals and explicit sensitive-path probing are Full-mode only.
BLACK_BOX_FORBIDDEN_PARAMS = frozenset({"protected_url", "login_url", "logout_url", "logout_method", "canaries",
                                        "identity_id", "identities", "approval_id", "paths", "exposure_paths",
                                        "credentials", "dsn"})


def black_box_params(tool: str, params: dict) -> dict:
    """Parameters a Black Box job runs with, whatever was requested: forbidden keys refused upstream; crawling
    always honours robots.txt within a small page budget and never guesses API-specification paths."""
    out = dict(params)
    if tool == "rt-discovery":
        out["respect_robots"] = True
        out["max_pages"] = min(int(out.get("max_pages", 25) or 25), 25)
        out["max_depth"] = min(int(out.get("max_depth", 2) or 2), 2)
        out["api_spec_paths"] = []
    return out

POLICIES: dict[AssessmentMode, ModePolicy] = {
    AssessmentMode.external_black_box: ModePolicy(
        mode=AssessmentMode.external_black_box, label="External Discovery",
        allowed_categories=BLACK_BOX_CATEGORIES, allowed_tools=BLACK_BOX_TOOLS, max_test_mode=Mode.passive,
        identities_allowed=False, requires_authorization=False, approvals_allowed=False,
        max_requests_per_second=1.0, max_requests_total=300, max_concurrency=1, respect_robots=True,
        max_verification="validated",
        allowed_exposure_classes=frozenset({"suspected_exposure", "configuration_weakness", "unverified"})),
    AssessmentMode.authorized_full: ModePolicy(
        mode=AssessmentMode.authorized_full, label="Authorized Adversarial Testing",
        allowed_categories=None, allowed_tools=None, max_test_mode=Mode.intrusive, identities_allowed=True,
        requires_authorization=True, approvals_allowed=True, max_requests_per_second=None, max_requests_total=None,
        max_concurrency=None, respect_robots=False, max_verification="confirmed", allowed_exposure_classes=None),
}

_MODE_RANK = {Mode.passive: 0, Mode.safe_active: 1, Mode.intrusive: 2}
_VERIFICATION_RANK = {"unverified": 0, "suspected": 1, "validated": 2, "confirmed": 3}


def parse_mode(value: str | None) -> AssessmentMode:
    """Unknown or missing values are rejected; records created before modes existed are authorized_full. Scope
    names are accepted too."""
    if value in (None, ""):
        return AssessmentMode.authorized_full
    if value in AuthorizationScope.__members__:
        return MODE_FOR_SCOPE[AuthorizationScope(value)]
    return AssessmentMode(value)


def policy(mode: str | AssessmentMode | None) -> ModePolicy:
    return POLICIES[parse_mode(mode)]


def task_violations(mode: str | AssessmentMode | None, *, category: str, tool: str, identity_count: int = 0,
                    test_mode: str | None = None, knowledge: str | KnowledgeMode | None = None,
                    secrets: bool = False) -> list[str]:
    """Reasons a task may not run under this authorization scope (``mode``) and, when given, knowledge mode
    (empty list: allowed)."""
    p = policy(mode)
    out: list[str] = []
    cat = CATEGORIES.get(category)
    if cat is None:
        return [f"unknown category {category!r}"]
    if p.allowed_categories is not None and category not in p.allowed_categories:
        out.append(f"{category} is not permitted in {p.label} mode")
    if p.allowed_tools is not None and tool not in p.allowed_tools:
        out.append(f"{tool} is not permitted in {p.label} mode")
    if _MODE_RANK[cat.mode] > _MODE_RANK[p.max_test_mode]:
        out.append(f"{cat.mode.value} testing is not permitted in {p.label} mode")
    if test_mode is not None and _MODE_RANK[Mode(test_mode)] > _MODE_RANK[p.max_test_mode]:
        out.append(f"{test_mode} task mode is not permitted in {p.label} mode")
    if identity_count and not p.identities_allowed:
        out.append(f"test identities (authenticated access) are not permitted in {p.label} mode")
    if knowledge is not None:
        out.extend(combination_problems(mode, knowledge))
        out.extend(knowledge_violations(knowledge, category=category, identity_count=identity_count,
                                        secrets=secrets))
    return out


def cap_verification(mode: str | AssessmentMode | None, verification: str) -> str:
    p = policy(mode)
    if _VERIFICATION_RANK.get(verification, 0) > _VERIFICATION_RANK[p.max_verification]:
        return p.max_verification
    return verification


def cap_exposure_class(mode: str | AssessmentMode | None, exposure_class: str | None) -> str | None:
    p = policy(mode)
    if exposure_class and p.allowed_exposure_classes is not None and exposure_class not in p.allowed_exposure_classes:
        return "suspected_exposure"
    return exposure_class
