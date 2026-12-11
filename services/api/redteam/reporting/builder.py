"""Builds the report data model (single source for JSON, HTML and PDF renderings)."""
from __future__ import annotations

import uuid
from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.config import get_settings
from redteam.db.base import utcnow
from redteam.db.models import (
    AgentRun,
    AgentTask,
    Assessment,
    AttackSurfaceItem,
    Authorization,
    Evidence,
    Finding,
    Organization,
    Project,
    TaskStatus,
    TestIdentity,
    User,
)
from redteam.orchestrator.graph import coverage_matrix, deterministic_summary
from redteam.policy.catalog import CATEGORIES
from redteam.policy.modes import (
    KNOWLEDGE_LABELS,
    SCOPE_LABELS,
    AssessmentMode,
    KnowledgeMode,
    parse_knowledge,
    parse_mode,
    parse_scope,
)
from redteam.services.authorization import verify_record

SEV_ORDER = ["critical", "high", "medium", "low", "info"]

SECTION_CATEGORIES = {
    "authentication": ("auth.session", "auth.session_invalidation"),
    "authorization": ("authz.access_control",),
    "api": ("api.security",),
    "database": ("db.config_audit",),
    "data_exposure": ("data.exposure",),
    "infrastructure": ("web.headers", "web.cors", "web.exposure", "web.dast_passive", "web.dast_active",
                       "cloud.config_audit", "code.sast", "code.secrets", "code.dependencies"),
}

POSTURE = [(9.0, "Critical", "Immediate action required: confirmed, high-impact weaknesses are present."),
           (7.0, "Poor", "Significant weaknesses require prompt remediation."),
           (4.0, "Fair", "Moderate weaknesses; remediation should be scheduled."),
           (0.1, "Good", "Only low-impact weaknesses were identified in tested areas."),
           (0.0, "Strong", "No weaknesses were identified in the tested areas.")]


def build_report(db: Session, assessment_id: uuid.UUID) -> dict[str, Any]:
    a = db.get(Assessment, assessment_id)
    project = db.get(Project, a.project_id)
    org = db.get(Organization, a.org_id)
    mode = parse_mode(a.assessment_mode)
    black_box = mode == AssessmentMode.external_black_box
    auth = None if black_box else db.get(Authorization, a.authorization_id)
    responsible = db.get(User, auth.responsible_user_id if auth else a.requested_by) if (auth or a.requested_by) \
        else None
    run = db.execute(select(AgentRun).where(AgentRun.assessment_id == a.id)
                     .order_by(AgentRun.started_at.desc())).scalars().first()
    tasks = db.execute(select(AgentTask).where(AgentTask.assessment_id == a.id)
                       .order_by(AgentTask.priority.desc())).scalars().all()
    findings = db.execute(select(Finding).where(Finding.last_assessment_id == a.id)).scalars().all()
    findings = sorted(findings, key=lambda f: (SEV_ORDER.index(f.severity.value), -f.risk_score))
    evidence = db.execute(select(Evidence).where(Evidence.assessment_id == a.id)).scalars().all()
    ev_by_finding: dict[str, list[Evidence]] = {}
    for e in evidence:
        ev_by_finding.setdefault(str(e.finding_id), []).append(e)
    surface = db.execute(select(AttackSurfaceItem).where(AttackSurfaceItem.assessment_id == a.id)).scalars().all()
    coverage = (run.state.get("coverage") if run else None) or coverage_matrix(a.categories, tasks)
    summary = (run.state.get("summary") if run else None) or {
        "source": "deterministic", **deterministic_summary(a.name, findings, coverage)}
    sev = Counter(f.severity.value for f in findings)
    ver = Counter(f.verification.value for f in findings)
    max_risk = max((f.risk_score for f in findings if f.verification.value in ("validated", "confirmed")), default=0.0)
    posture = next(p for p in POSTURE if max_risk >= p[0])
    retest = None
    if a.retest_of_id:
        retest = [{"title": f.title, "result": f.retest_result or "not_retested", "severity": f.severity.value}
                  for f in db.execute(select(Finding).where(Finding.project_id == a.project_id,
                                                            Finding.retested_at.is_not(None))).scalars()]

    def f_dict(f: Finding) -> dict[str, Any]:
        return {
            "id": str(f.id), "title": f.title, "category": f.category,
            "category_label": CATEGORIES[f.category].label if f.category in CATEGORIES else f.category,
            "severity": f.severity.value, "cvss_score": f.cvss_score, "cvss_vector": f.cvss_vector,
            "confidence": f.confidence.value, "verification": f.verification.value,
            "exposure_class": f.exposure_class.value if f.exposure_class else None, "status": f.status.value,
            "endpoint": f.endpoint, "component": f.component, "cwe": f.cwe, "references": f.references,
            "description": f.description, "business_impact": f.business_impact, "risk_score": f.risk_score,
            "testing_identity": f.testing_identity, "expected_permission": f.expected_permission,
            "observed_permission": f.observed_permission, "reproduction": f.reproduction,
            "remediation": f.remediation, "tool": f"{f.tool_name} {f.tool_version}".strip(),
            "first_seen": f.first_seen.isoformat(), "last_seen": f.last_seen.isoformat(),
            "occurrences": f.occurrences, "affected_endpoints": list(f.affected_endpoints or [])[:50], "retest_result": f.retest_result,
            "evidence": [{"id": str(e.id), "kind": e.kind, "sha256": e.sha256, "size": e.size_bytes,
                          "content_type": e.content_type, "preview": e.preview if e.content_type == "application/json"
                          else {"note": "binary evidence (screenshot) available in the Evidence Centre"},
                          "created_at": e.created_at.isoformat()} for e in ev_by_finding.get(str(f.id), [])],
        }

    fds = [f_dict(f) for f in findings]

    def section(key: str) -> dict[str, Any]:
        cats = SECTION_CATEGORIES[key]
        return {"coverage": [c for c in coverage if c["category"] in cats],
                "findings": [f for f in fds if f["category"] in cats],
                "selected": any(c in a.categories for c in cats)}

    snap = (a.scope_context or {}).get("scope_snapshot", {}) if black_box else auth.scope_snapshot
    exposure = exposure_summary(fds)
    knowledge = parse_knowledge(a.knowledge_mode)
    scope = parse_scope(a.authorization_scope or a.assessment_mode)
    mode_info = {"key": mode.value, "authorization_scope": scope.value, "knowledge_mode": knowledge.value,
                 "label": f"{SCOPE_LABELS[scope]} · {KNOWLEDGE_LABELS[knowledge]}",
                 "description": MODE_DESCRIPTIONS[mode] + " " + KNOWLEDGE_DESCRIPTIONS[knowledge]}
    if black_box:
        authorization = None
        mode_sections: dict[str, Any] = {"black_box": _black_box_sections(a, fds, surface, snap, db, responsible)}
        title = f"External Discovery (Black Box) Attack Surface Report - {a.name}"
    else:
        authorization = {"id": str(auth.id), "responsible": responsible.full_name or responsible.email,
                         "statement": auth.statement, "valid_from": auth.valid_from.isoformat(),
                         "expires_at": auth.expires_at.isoformat(), "record_hash": auth.record_hash,
                         "signature_valid": verify_record(auth),
                         "revoked_at": auth.revoked_at.isoformat() if auth.revoked_at else None}
        mode_sections = {"full": _full_sections(db, a, fds, tasks)}
        title = f"Security Assessment Report - {a.name}"
    return {
        "meta": {"report_version": "1.2", "generated_at": utcnow().isoformat(), "platform": get_settings().app_name,
                 "classification": "CONFIDENTIAL", "assessment_mode": mode.value,
                 "authorization_scope": scope.value, "knowledge_mode": knowledge.value},
        "assessment_mode": mode_info,
        "exposure_summary": exposure,
        **mode_sections,
        "cover": {"title": title, "assessment_mode": mode_info["label"], "organization": org.name,
                  "project": project.name, "assessment_id": str(a.id), "status": a.status.value,
                  "started_at": a.started_at.isoformat() if a.started_at else None,
                  "completed_at": a.completed_at.isoformat() if a.completed_at else None},
        "executive_summary": {**summary, "severity_counts": {s: sev.get(s, 0) for s in SEV_ORDER},
                              "verification_counts": dict(ver), "total_findings": len(findings)},
        "scope": {"environment": snap.get("environment"), "assets": snap.get("assets", []),
                  "allowed_hosts": snap.get("allowed_hosts", []), "allowed_ports": snap.get("allowed_ports", []),
                  "allowed_path_prefixes": snap.get("allowed_path_prefixes", []),
                  "excluded_paths": snap.get("excluded_paths", []), "categories_selected": a.categories,
                  "categories_authorized": snap.get("allowed_categories", []),
                  "rate_limit_rps": snap.get("max_requests_per_second"),
                  "request_budget": snap.get("max_requests_total"), "requests_used": a.request_count},
        "authorization": authorization,
        "architecture": {
            "technologies": sorted({s.location for s in surface if s.kind == "technology"}),
            "api_specs": [s.details for s in surface if s.kind == "api_spec"],
            "routes": len([s for s in surface if s.kind == "route"]),
            "api_operations": len([s for s in surface if s.kind == "api_operation"]),
            "forms": len([s for s in surface if s.kind == "form"])},
        "asset_inventory": [{"kind": s.kind, "method": s.method, "location": s.location}
                            for s in sorted(surface, key=lambda s: (s.kind, s.location))][:500],
        "methodology": {
            "references": ["OWASP WSTG v4.2", "OWASP ASVS 4.0.3", "OWASP API Security Top 10 (2023)", "CVSS v3.1"],
            "planner": run.llm_provider if run else "none", "plan_rationale": run.plan_rationale if run else "",
            "tasks": [{"agent": t.agent, "tool": t.tool, "category": t.category, "mode": t.mode,
                       "status": t.status.value, "requires_approval": t.requires_approval,
                       "rationale": t.rationale, "checks_passed": len(t.result_summary.get("checks_passed", [])),
                       "checks_not_run": t.result_summary.get("checks_not_run", []),
                       "error": t.result_summary.get("error", "")} for t in tasks],
            "verification_levels": {
                "confirmed": "Impact proven with evidence (e.g. canary marker returned to an unauthorized identity).",
                "validated": "Weakness reproduced by a controlled check with recorded evidence.",
                "suspected": "Indicator reported by a check or tool; not reproduced - requires manual validation.",
                "unverified": "Check inconclusive; treat the area as untested."}},
        "authentication": section("authentication"), "authorization_assessment": section("authorization"),
        "api_security": section("api"), "database_security": section("database"),
        "data_exposure": section("data_exposure"), "infrastructure": section("infrastructure"),
        "vulnerability_register": [{k: f[k] for k in ("id", "title", "severity", "cvss_score", "verification",
                                                      "confidence", "category_label", "endpoint", "status")}
                                   for f in fds],
        "findings": fds,
        "risk_analysis": {"max_risk": max_risk,
                          "by_category": dict(Counter(f["category_label"] for f in fds)),
                          "top_risks": [{"title": f["title"], "risk_score": f["risk_score"],
                                         "business_impact": f["business_impact"]}
                                        for f in sorted(fds, key=lambda x: -x["risk_score"])[:10]]},
        "remediation": [{"title": f["title"], "severity": f["severity"], "remediation": f["remediation"]}
                        for f in fds if f["severity"] != "info"],
        "retest": retest,
        "coverage": coverage,
        "limitations": _limitations(a, tasks, coverage),
        "posture": {"rating": posture[1], "statement": posture[2], "max_validated_risk": max_risk},
    }


KNOWLEDGE_DESCRIPTIONS = {
    KnowledgeMode.black_box: "Knowledge: Black Box - no privileged information about the target's internals was "
                             "given to the agents.",
    KnowledgeMode.grey_box: "Knowledge: Grey Box - owner-provided test identities and documentation were used.",
    KnowledgeMode.white_box: "Knowledge: White Box - source code and internal integration credentials were used.",
}
MODE_DESCRIPTIONS = {
    AssessmentMode.external_black_box: (
        "Public attack-surface intelligence. Ownership was not verified, so only passive, non-invasive observation "
        "of publicly available information was performed: no authentication, no exploitation, no retrieval of "
        "sensitive content. Every exposure listed is an indicator that requires owner-authorized validation."),
    AssessmentMode.authorized_full: (
        "Deep application security assessment of owner-verified assets under the signed authorization record "
        "below, within its scope, categories, request limits and approval policy."),
}
CONFIRMED_CLASSES = {"confirmed_authorization_failure", "verified_synthetic_data_access"}
CONFIG_CATEGORIES = {"web.headers", "web.cors", "public.tls", "public.dns"}
INDICATOR_CATEGORIES = {"public.exposure_indicators", "public.js_assets", "intel.advisories"}


def exposure_summary(fds: list[dict[str, Any]]) -> dict[str, Any]:
    """Explicit split between confirmed exposures (impact proven with evidence) and suspected ones (indicators)."""
    def row(f: dict[str, Any]) -> dict[str, Any]:
        return {"id": f["id"], "title": f["title"], "endpoint": f["endpoint"], "severity": f["severity"],
                "verification": f["verification"], "exposure_class": f["exposure_class"]}

    confirmed = [row(f) for f in fds if f["verification"] == "confirmed" or f["exposure_class"] in CONFIRMED_CLASSES]
    ids = {r["id"] for r in confirmed}
    suspected = [row(f) for f in fds if f["id"] not in ids and (
        f["verification"] in ("suspected", "unverified") or f["exposure_class"] == "suspected_exposure")]
    return {"confirmed": confirmed, "suspected": suspected, "confirmed_count": len(confirmed),
            "suspected_count": len(suspected),
            "statement": "Confirmed exposures were proven with evidence (for example a synthetic canary record read "
                         "by an unauthorized identity). Suspected exposures are indicators that were not "
                         "reproduced; they are not claims of successful exploitation."}


def _black_box_sections(a: Assessment, fds: list[dict[str, Any]], surface: list[AttackSurfaceItem],
                        snap: dict[str, Any], db: Session, requester: User | None) -> dict[str, Any]:
    from redteam.scope.context import guard_for_payload
    from redteam.scope.guard import ScopeViolation

    try:
        guard_for_payload({**(a.scope_context or {}), "revoked": False}, a.assessment_mode)
        signature_valid = True
    except (ScopeViolation, KeyError):
        signature_valid = False
    by_kind: dict[str, list[AttackSurfaceItem]] = {}
    for s in surface:
        by_kind.setdefault(s.kind, []).append(s)
    indicators = [f for f in fds if f["category"] in INDICATOR_CATEGORIES or f["exposure_class"] == "suspected_exposure"]
    actions = list(dict.fromkeys(
        [*[f"{f['title']}: {f['remediation']}" for f in fds if f["severity"] != "info"][:25], "Validate every exposure indicator in this report under an Authorized Full assessment (verify ownership " "or record documented authorization first) before treating it as a confirmed vulnerability.", "Remove sensitive paths from robots.txt and public pages; restrict them by authentication instead.", "Rotate any credential that matches a pattern reported in public JavaScript after confirming it is live."]))
    return {
        "context": {"target": a.target_host, "requested_by": (requester.full_name or requester.email)
                    if requester else "", "acknowledgement": (a.scope_context or {}).get("statement", ""),
                    "valid_from": snap.get("valid_from"), "expires_at": snap.get("expires_at"),
                    "signature_valid": signature_valid, "ownership_verified": False,
                    "rate_limit_rps": snap.get("max_requests_per_second"),
                    "request_budget": snap.get("max_requests_total"), "robots_txt_respected": True},
        "public_attack_surface": {
            "subdomains": [{"host": s.location, "in_scope": bool(s.details.get("in_scope")), "scanned": False}
                           for s in by_kind.get("subdomain", [])][:200],
            "robots_disallow": [s.location for s in by_kind.get("robots_disallow", [])][:100],
            "script_assets": [s.location for s in by_kind.get("script", []) + by_kind.get("js_asset", [])][:100]},
        "discovered_assets": [{"kind": s.kind, "location": s.location} for s in surface][:500],
        "technologies": sorted({s.location for s in by_kind.get("technology", [])}),
        "public_endpoints": sorted({f"{s.method} {s.location}".strip() for s in surface
                                    if s.kind in ("route", "api_operation", "api_spec", "api_reference")})[:300],
        "security_configuration_findings": [f for f in fds if f["category"] in CONFIG_CATEGORIES],
        "exposure_indicators": indicators,
        "confidence_levels": dict(Counter(f["confidence"] for f in fds)),
        "unverified_observations": [f for f in fds if f["verification"] in ("suspected", "unverified")],
        "recommended_owner_actions": actions,
    }


def _full_sections(db: Session, a: Assessment, fds: list[dict[str, Any]], tasks: list[AgentTask]) -> dict[str, Any]:
    idents = db.execute(select(TestIdentity).where(TestIdentity.project_id == a.project_id, TestIdentity.id.in_(
        [uuid.UUID(i) for i in a.identity_ids] or [uuid.uuid4()]))).scalars().all()
    return {
        # Names and roles only: credentials never appear in reports.
        "test_identities": [{"name": i.name, "role": i.role_label, "auth_type": i.auth_type} for i in idents],
        "authenticated_results": [f for f in fds if f["testing_identity"] and f["testing_identity"] != "anonymous"],
        "authorization_findings": [f for f in fds if f["category"] == "authz.access_control"],
        "verified_synthetic_data_access": [f for f in fds if f["exposure_class"] == "verified_synthetic_data_access"
                                           or (f["category"] == "data.exposure" and f["verification"] == "confirmed")],
        "reproduction_evidence": [{"id": f["id"], "title": f["title"], "verification": f["verification"],
                                   "reproduction": f["reproduction"],
                                   "evidence": [{"kind": e["kind"], "sha256": e["sha256"]} for e in f["evidence"]]}
                                  for f in fds if f["verification"] in ("validated", "confirmed") and f["evidence"]],
    }


def _limitations(a: Assessment, tasks: list[AgentTask], coverage: list[dict[str, Any]]) -> list[str]:
    if a.assessment_mode == AssessmentMode.external_black_box.value:
        out = ["External Discovery (Black Box): ownership was not verified; only passive observation of public information "
               "was performed within a server-defined scope (one host, low request budget, robots.txt honoured).",
               "No authentication, exploitation, credential testing or retrieval of sensitive content was attempted; "
               "sensitive locations were recorded as indicators without being requested.",
               "Indicators are not confirmed vulnerabilities. Validate them under an Authorized Full assessment.",
               "Absence of findings is not proof that no vulnerability exists."]
    else:
        out = ["Testing was limited to the authorized scope, categories and request budget listed in this report.",
               "Suspected findings are indicators that were not reproduced and require manual validation.",
               "Absence of findings in a tested category is not proof that no vulnerability exists."]
    for c in coverage:
        if not c["tested"]:
            out.append(f"{c['label']} was NOT tested: {'; '.join(c['reasons'][:2]) or 'no reason recorded'}.")
        elif c["status"] == "partially_tested":
            out.append(f"{c['label']} was only partially tested (stopped early by budget, rate limiting or "
                       "cancellation).")
    for t in tasks:
        for n in t.result_summary.get("checks_not_run", [])[:3]:
            out.append(f"{t.tool} ({t.category}): {n}")
        if t.status == TaskStatus.rejected:
            out.append(f"{t.tool} ({t.category}) was rejected by a human approver and not executed.")
    if a.status.value != "completed":
        out.append(f"The assessment status is '{a.status.value}'; results may be incomplete.")
    return out[:60]
