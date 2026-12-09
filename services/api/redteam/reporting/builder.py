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
    User,
)
from redteam.orchestrator.graph import coverage_matrix, deterministic_summary
from redteam.policy.catalog import CATEGORIES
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
    auth = db.get(Authorization, a.authorization_id)
    responsible = db.get(User, auth.responsible_user_id)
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

    snap = auth.scope_snapshot
    return {
        "meta": {"report_version": "1.0", "generated_at": utcnow().isoformat(), "platform": get_settings().app_name,
                 "classification": "CONFIDENTIAL"},
        "cover": {"title": f"Security Assessment Report - {a.name}", "organization": org.name,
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
        "authorization": {"id": str(auth.id), "responsible": responsible.full_name or responsible.email,
                          "statement": auth.statement, "valid_from": auth.valid_from.isoformat(),
                          "expires_at": auth.expires_at.isoformat(), "record_hash": auth.record_hash,
                          "signature_valid": verify_record(auth),
                          "revoked_at": auth.revoked_at.isoformat() if auth.revoked_at else None},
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


def _limitations(a: Assessment, tasks: list[AgentTask], coverage: list[dict[str, Any]]) -> list[str]:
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
