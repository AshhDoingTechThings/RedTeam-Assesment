"""Findings, evidence, attack surface, attack-path graph, remediation and reports."""
from __future__ import annotations

import uuid
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from redteam.api.deps import OrgContext, client_ip, get_db, get_or_404, require
from redteam.api.schemas import (
    EvidenceOut,
    FindingOut,
    FindingUpdateIn,
    RemediationOut,
    RemediationUpdateIn,
    ReportIn,
    ReportOut,
)
from redteam.audit.log import record as audit
from redteam.db.base import utcnow
from redteam.db.models import (
    Assessment,
    Asset,
    AttackSurfaceItem,
    Evidence,
    Finding,
    FindingStatus,
    RemediationStatus,
    RemediationTask,
    Report,
)
from redteam.reporting.builder import build_report
from redteam.reporting.render import RENDERERS
from redteam.storage.objects import get_store

router = APIRouter(prefix="/api/v1/orgs/{org_id}", tags=["findings"])


@router.get("/findings", response_model=list[FindingOut])
def list_findings(project_id: uuid.UUID | None = None, assessment_id: uuid.UUID | None = None,
                  category: str | None = None, category_prefix: str | None = None, severity: str | None = None,
                  verification: str | None = None, status: str | None = None,
                  assessment_mode: str | None = None,
                  ctx: OrgContext = Depends(require("finding:read")), db: Session = Depends(get_db)):
    q = select(Finding).where(Finding.org_id == ctx.org_id)
    if assessment_mode:
        q = q.where(Finding.assessment_mode == assessment_mode)
    if project_id:
        q = q.where(Finding.project_id == project_id)
    if assessment_id:
        q = q.where(Finding.last_assessment_id == assessment_id)
    if category:
        q = q.where(Finding.category == category)
    if category_prefix:
        q = q.where(Finding.category.startswith(category_prefix))
    if severity:
        q = q.where(Finding.severity == severity)
    if verification:
        q = q.where(Finding.verification == verification)
    if status:
        q = q.where(Finding.status == status)
    return db.execute(q.order_by(Finding.risk_score.desc(), Finding.last_seen.desc()).limit(1000)).scalars().all()


@router.get("/findings/{finding_id}")
def get_finding(finding_id: uuid.UUID, ctx: OrgContext = Depends(require("finding:read")),
                db: Session = Depends(get_db)) -> dict:
    f = get_or_404(db, Finding, finding_id, ctx.org_id)
    out = {"finding": FindingOut.model_validate(f).model_dump(mode="json")}
    if "evidence:read" in ctx.permissions:
        ev = db.execute(select(Evidence).where(Evidence.finding_id == f.id).order_by(Evidence.created_at)).scalars()
        out["evidence"] = [EvidenceOut.model_validate(e).model_dump(mode="json") for e in ev]
    rem = db.execute(select(RemediationTask).where(RemediationTask.finding_id == f.id)).scalars()
    out["remediation_tasks"] = [RemediationOut.model_validate(r).model_dump(mode="json") for r in rem]
    return out


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def triage(finding_id: uuid.UUID, body: FindingUpdateIn, request: Request,
           ctx: OrgContext = Depends(require("finding:write")), db: Session = Depends(get_db)):
    f = get_or_404(db, Finding, finding_id, ctx.org_id)
    f.status = FindingStatus(body.status)
    f.history = [*f.history, {"at": utcnow().isoformat(), "event": f"status:{body.status}",
                              "by": str(ctx.user_id), "comment": body.comment[:500]}][-50:]
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="finding.triaged",
          resource_type="finding", resource_id=f.id, ip=client_ip(request), details={"status": body.status})
    return f


@router.get("/evidence", response_model=list[EvidenceOut])
def list_evidence(assessment_id: uuid.UUID | None = None, ctx: OrgContext = Depends(require("evidence:read")),
                  db: Session = Depends(get_db)):
    q = select(Evidence).where(Evidence.org_id == ctx.org_id)
    if assessment_id:
        q = q.where(Evidence.assessment_id == assessment_id)
    return db.execute(q.order_by(Evidence.created_at.desc()).limit(500)).scalars().all()


@router.get("/evidence/{evidence_id}/content")
def evidence_content(evidence_id: uuid.UUID, request: Request, ctx: OrgContext = Depends(require("evidence:read")),
                     db: Session = Depends(get_db)) -> Response:
    e = get_or_404(db, Evidence, evidence_id, ctx.org_id)
    try:
        data = get_store().get(e.storage_key, expected_sha256=e.sha256)
    except ValueError as exc:
        raise HTTPException(409, "evidence integrity check failed") from exc
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="evidence.downloaded",
          resource_type="evidence", resource_id=e.id, ip=client_ip(request))
    return Response(data, media_type=e.content_type, headers={
        "Content-Disposition": f'attachment; filename="evidence-{e.id}.{"png" if e.content_type == "image/png" else "json"}"',
        "X-Evidence-SHA256": e.sha256})


@router.get("/evidence/{evidence_id}/verify")
def verify_evidence(evidence_id: uuid.UUID, ctx: OrgContext = Depends(require("evidence:read")),
                    db: Session = Depends(get_db)) -> dict:
    e = get_or_404(db, Evidence, evidence_id, ctx.org_id)
    try:
        get_store().get(e.storage_key, expected_sha256=e.sha256)
        return {"id": str(e.id), "sha256": e.sha256, "intact": True}
    except (ValueError, FileNotFoundError):
        return {"id": str(e.id), "sha256": e.sha256, "intact": False}


@router.get("/attack-surface")
def attack_surface(project_id: uuid.UUID | None = None, ctx: OrgContext = Depends(require("asset:read")),
                   db: Session = Depends(get_db)) -> list[dict]:
    q = select(AttackSurfaceItem).where(AttackSurfaceItem.org_id == ctx.org_id)
    if project_id:
        q = q.where(AttackSurfaceItem.project_id == project_id)
    return [{"id": str(s.id), "asset_id": str(s.asset_id), "kind": s.kind, "method": s.method,
             "location": s.location, "details": s.details, "first_seen": s.first_seen.isoformat(),
             "last_seen": s.last_seen.isoformat()} for s in db.execute(q.order_by(AttackSurfaceItem.kind)
                                                                       .limit(3000)).scalars()]


@router.get("/attack-graph")
def attack_graph(project_id: uuid.UUID, ctx: OrgContext = Depends(require("finding:read")),
                 db: Session = Depends(get_db)) -> dict:
    """Asset -> exposed entry point -> weakness -> impact graph built from real findings and surface data."""
    nodes: list[dict] = [{"id": "internet", "type": "source", "label": "Internet / unauthenticated attacker"}]
    edges: list[dict] = []
    assets = db.execute(select(Asset).where(Asset.org_id == ctx.org_id, Asset.project_id == project_id)).scalars().all()
    findings = db.execute(select(Finding).where(Finding.org_id == ctx.org_id, Finding.project_id == project_id,
                                                Finding.status.in_([FindingStatus.open, FindingStatus.in_remediation]))
                          ).scalars().all()
    surface = Counter((str(s.asset_id), s.kind) for s in db.execute(
        select(AttackSurfaceItem).where(AttackSurfaceItem.project_id == project_id)).scalars())
    impacts = {"confirmed": "Proven data access", "validated": "Exploitable weakness"}
    for a in assets:
        nid = f"asset:{a.id}"
        nodes.append({"id": nid, "type": "asset", "label": a.name, "asset_type": a.asset_type.value,
                      "criticality": a.criticality.value, "routes": surface.get((str(a.id), "route"), 0),
                      "api_operations": surface.get((str(a.id), "api_operation"), 0)})
        edges.append({"source": "internet", "target": nid, "label": "reachable"})
    for f in findings:
        if f.severity.value == "info":
            continue
        fid = f"finding:{f.id}"
        nodes.append({"id": fid, "type": "finding", "label": f.title, "severity": f.severity.value,
                      "verification": f.verification.value, "finding_id": str(f.id)})
        edges.append({"source": f"asset:{f.asset_id}" if f.asset_id else "internet", "target": fid,
                      "label": f.endpoint[:60]})
        if f.verification.value in impacts and f.severity.value in ("medium", "high", "critical"):
            iid = f"impact:{f.verification.value}:{f.category}"
            if not any(n["id"] == iid for n in nodes):
                nodes.append({"id": iid, "type": "impact",
                              "label": f"{impacts[f.verification.value]} ({f.category.split('.')[0]})"})
            edges.append({"source": fid, "target": iid, "label": f.verification.value})
    return {"nodes": nodes, "edges": edges}


@router.get("/remediation", response_model=list[RemediationOut])
def list_remediation(ctx: OrgContext = Depends(require("finding:read")), db: Session = Depends(get_db)):
    return db.execute(select(RemediationTask).where(RemediationTask.org_id == ctx.org_id)
                      .order_by(RemediationTask.created_at.desc()).limit(1000)).scalars().all()


@router.patch("/remediation/{task_id}", response_model=RemediationOut)
def update_remediation(task_id: uuid.UUID, body: RemediationUpdateIn, request: Request,
                       ctx: OrgContext = Depends(require("remediation:write")), db: Session = Depends(get_db)):
    t = get_or_404(db, RemediationTask, task_id, ctx.org_id)
    if body.status:
        t.status = RemediationStatus(body.status)
        f = db.get(Finding, t.finding_id)
        if body.status in ("in_progress", "ready_for_retest") and f.status == FindingStatus.open:
            f.status = FindingStatus.in_remediation
    if body.assignee_id is not None:
        t.assignee_id = body.assignee_id
    if body.due_date is not None:
        t.due_date = body.due_date
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="remediation.updated",
          resource_type="remediation_task", resource_id=t.id, ip=client_ip(request),
          details={"status": body.status})
    return t


@router.get("/reports", response_model=list[ReportOut])
def list_reports(assessment_id: uuid.UUID | None = None, ctx: OrgContext = Depends(require("report:read")),
                 db: Session = Depends(get_db)):
    q = select(Report).where(Report.org_id == ctx.org_id)
    if assessment_id:
        q = q.where(Report.assessment_id == assessment_id)
    return db.execute(q.order_by(Report.created_at.desc()).limit(200)).scalars().all()


@router.post("/assessments/{assessment_id}/reports", response_model=ReportOut, status_code=201)
def generate_report(assessment_id: uuid.UUID, body: ReportIn, request: Request,
                    ctx: OrgContext = Depends(require("report:generate")), db: Session = Depends(get_db)):
    a = get_or_404(db, Assessment, assessment_id, ctx.org_id)
    data = build_report(db, a.id)
    renderer, _ = RENDERERS[body.format]
    content = renderer(data)
    rid = uuid.uuid4()
    key = f"org/{a.org_id}/reports/{rid}.{body.format}"
    sha = get_store().put(key, content)
    r = Report(id=rid, org_id=a.org_id, project_id=a.project_id, assessment_id=a.id, format=body.format,
               assessment_mode=a.assessment_mode, storage_key=key, sha256=sha, size_bytes=len(content), generated_by=ctx.user_id)
    db.add(r)
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="report.generated",
          resource_type="report", resource_id=rid, ip=client_ip(request), details={"format": body.format, "sha256": sha,
                                                                         "assessment_mode": a.assessment_mode})
    db.flush()
    return r


@router.get("/reports/{report_id}/download")
def download_report(report_id: uuid.UUID, request: Request, ctx: OrgContext = Depends(require("report:read")),
                    db: Session = Depends(get_db)) -> Response:
    r = get_or_404(db, Report, report_id, ctx.org_id)
    data = get_store().get(r.storage_key, expected_sha256=r.sha256)
    _, media = RENDERERS[r.format]
    audit(db, org_id=ctx.org_id, actor_type="user", actor_id=ctx.user_id, action="report.downloaded",
          resource_type="report", resource_id=r.id, ip=client_ip(request))
    headers = {"Content-Disposition": f'attachment; filename="redteam-report-{r.assessment_id}.{r.format}"',
               "X-Report-SHA256": r.sha256}
    if r.format == "html":
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
    return Response(data, media_type=media, headers=headers)
