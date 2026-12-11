"""Attack Path Intelligence and Risk Analysis.

Builds a graph of one assessment from recorded facts only (signed scope, discovered surface, stored findings and
their evidence, owner-registered canaries) - nothing here contacts a target or asks a model:

Nodes   attacker | asset | entry_point | auth_boundary | api_dependency | trust | vulnerability | data_resource |
        control_failure
Edges   reaches (attacker -> entry), exposes (entry -> asset), affects (vulnerability -> entry/asset),
        crosses (vulnerability -> auth_boundary), accesses (vulnerability -> data_resource),
        trusts (trust -> asset), depends_on (api op -> asset), enables (vulnerability -> vulnerability)

A path is VERIFIED only when every vulnerability on it is backed by stored evidence at the "validated" tier or
stronger (redteam.evidence.tiers); any suspected or merely observed step makes the whole path HYPOTHETICAL. Only
verified paths contribute to the risk score: speculative chains are listed for the analyst but never raise risk.
"""
from __future__ import annotations

import uuid
from collections import defaultdict
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from redteam.db.models import Assessment, AttackSurfaceItem, CanaryResource, Evidence, Finding
from redteam.evidence.tiers import evidence_tier, tier_label, tier_rank
from redteam.scope.context import assessment_payload
from redteam.scope.guard import ScopeViolation

CRITICALITY_FACTOR = {"low": 0.6, "medium": 0.8, "high": 1.0, "critical": 1.2}
VERIFIED_MIN_RANK = tier_rank("validated_vulnerability")
CONFIRMED_MIN_RANK = tier_rank("confirmed_synthetic_access")
# Findings that cross an authentication/authorization boundary or reach data, and what they reach.
BOUNDARY_TYPES = {"broken_object_level_authorization", "broken_function_level_authorization",
                  "synthetic_data_exposure", "api_missing_authentication", "session_not_invalidated_on_logout",
                  "idor", "mass_assignment"}
DATA_TYPES = {"synthetic_data_exposure", "broken_object_level_authorization", "api_excessive_data_exposure",
              "exposed_env_file", "exposed_git_repository", "credential_pattern_public_js"}
# Findings that hand an attacker something usable toward another weakness (secrets, source, a map of the API, a
# reachable service, credentialed cross-origin reads). Hardening gaps such as a missing CSP, a missing HttpOnly flag or
# a version banner are reported on their own but never chained: they do not enable an authorization or data failure.
ENABLER_TYPES = {"exposed_git_repository", "exposed_env_file", "cors_arbitrary_origin_credentials",
                 "credential_pattern_public_js", "source_map_public", "sensitive_path_advertised",
                 "sensitive_resource_linked", "api_spec_public", "exposed_network_service", "exposed_sensitive_service"}
TRUST_TYPES = {"cors_arbitrary_origin_credentials", "cors_null_origin", "cors_reflected_origin"}
MAX_ENTRY_POINTS = 60


def _origin(url: str) -> str:
    p = urlsplit(url if "://" in url else url.split(" ", 1)[-1])
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""


def _path(endpoint: str) -> str:
    rest = endpoint.split(" ", 1)[1] if " " in endpoint and endpoint.split(" ", 1)[0].isupper() else endpoint
    return urlsplit(rest).path or "/"


def build_attack_graph(db: Session, a: Assessment) -> dict[str, Any]:
    try:
        snapshot = assessment_payload(db, a)["scope_snapshot"]
    except ScopeViolation:  # a broken or missing scope still yields a graph of what was recorded
        snapshot = {}
    assets = {str(x["id"]): x for x in snapshot.get("assets", [])}
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []

    def node(nid: str, kind: str, label: str, **extra: Any) -> str:
        nodes.setdefault(nid, {"id": nid, "kind": kind, "label": label[:200], **extra})
        return nid

    def edge(src: str, dst: str, kind: str, verified: bool) -> None:
        edges.append({"source": src, "target": dst, "kind": kind, "verified": verified})

    attacker = node("attacker", "attacker", "External attacker (unauthenticated)")
    for aid, x in assets.items():
        node(f"asset:{aid}", "asset", x.get("name") or x.get("identifier", aid), asset_type=x.get("type"),
             identifier=x.get("identifier"), criticality=x.get("criticality", "medium"))
        attrs = x.get("attributes") or {}
        if attrs.get("protected_url") or attrs.get("login_url") or a.knowledge_mode != "black_box":
            node(f"boundary:{aid}:authn", "auth_boundary", f"Authentication boundary of {x.get('name', aid)}")
            edge(f"boundary:{aid}:authn", f"asset:{aid}", "guards", True)
        if a.knowledge_mode != "black_box":
            node(f"boundary:{aid}:authz", "auth_boundary", f"Authorization boundary of {x.get('name', aid)}")
            edge(f"boundary:{aid}:authz", f"asset:{aid}", "guards", True)

    surface = db.execute(select(AttackSurfaceItem).where(AttackSurfaceItem.project_id == a.project_id,
                                                         AttackSurfaceItem.assessment_id == a.id)).scalars().all()
    entries: dict[tuple[str, str], str] = {}
    for s in surface:
        aid = str(s.asset_id)
        if aid not in assets:
            continue
        if s.kind in ("route", "api_operation", "form") and len(entries) < MAX_ENTRY_POINTS:
            path = _path(s.location)
            nid = node(f"entry:{aid}:{s.method}:{path}", "entry_point", f"{s.method} {path}".strip(),
                       asset_id=aid, source=s.kind)
            entries[(aid, path)] = nid
            edge(attacker, nid, "reaches", True)
            edge(nid, f"asset:{aid}", "exposes", True)
            if s.kind == "api_operation":
                dep = node(f"api:{aid}:{path}", "api_dependency", f"API {s.method} {path}", asset_id=aid,
                           requires_auth=bool((s.details or {}).get("security")))
                edge(dep, f"asset:{aid}", "depends_on", True)

    canaries = db.execute(select(CanaryResource).where(CanaryResource.project_id == a.project_id,
                                                       CanaryResource.status != "retired")).scalars().all()
    for c in canaries:
        if str(c.asset_id) in assets:
            node(f"data:{c.id}", "data_resource", f"Synthetic {c.kind}: {c.name}", asset_id=str(c.asset_id),
                 synthetic=True)

    evidence_counts = dict(db.execute(select(Evidence.finding_id, func.count(Evidence.id)).where(
        Evidence.assessment_id == a.id).group_by(Evidence.finding_id)).all())
    findings = db.execute(select(Finding).where(Finding.last_assessment_id == a.id)).scalars().all()
    vulns: list[dict[str, Any]] = []
    for f in findings:
        info = {"verification": f.verification.value, "exposure_class": f.exposure_class.value
                if f.exposure_class else None, "type_key": f.type_key,
                "evidence_count": int(evidence_counts.get(f.id, 0)), "has_evidence": bool(evidence_counts.get(f.id))}
        tier = evidence_tier(info)
        rank = tier_rank(tier)
        aid = str(f.asset_id) if f.asset_id else next(iter(assets), "")
        vid = node(f"vuln:{f.id}", "vulnerability", f.title, finding_id=str(f.id), type_key=f.type_key,
                   severity=f.severity.value, cvss=f.cvss_score, tier=tier, tier_label=tier_label(tier),
                   evidence_backed=rank >= VERIFIED_MIN_RANK, confirmed=rank >= CONFIRMED_MIN_RANK, asset_id=aid)
        verified = rank >= VERIFIED_MIN_RANK
        target = entries.get((aid, _path(f.endpoint))) or (f"asset:{aid}" if aid in assets else None)
        if target:
            edge(vid, target, "affects", verified)
        if f.type_key in BOUNDARY_TYPES and aid in assets:
            b = f"boundary:{aid}:authz" if "authorization" in f.type_key or f.type_key in (
                "synthetic_data_exposure", "idor", "mass_assignment") else f"boundary:{aid}:authn"
            node(b, "auth_boundary", f"{'Authorization' if b.endswith('authz') else 'Authentication'} boundary")
            edge(vid, b, "crosses", verified)
            if verified:
                cf = node(f"control:{f.id}", "control_failure", f"Control failure: {f.title}", finding_id=str(f.id))
                edge(vid, cf, "demonstrates", True)
        if f.type_key in TRUST_TYPES and aid in assets:
            t = node(f"trust:{aid}:any-origin", "trust", "Browser trust granted to arbitrary origins")
            edge(t, f"asset:{aid}", "trusts", verified)
        reached = []
        if f.type_key in DATA_TYPES:
            reached = [n for n in nodes.values() if n["kind"] == "data_resource" and n.get("asset_id") == aid]
            if not reached and aid in assets:
                reached = [nodes[node(f"data:{aid}:unspecified", "data_resource", "Application data (unspecified)",
                                      asset_id=aid, synthetic=False)]]
            for d in reached:
                # Access to a data resource is only "verified" with confirmed-tier evidence (synthetic canary read).
                edge(vid, d["id"], "accesses", rank >= CONFIRMED_MIN_RANK)
        vulns.append({"id": vid, "finding": f, "rank": rank, "verified": verified, "asset": aid,
                      "data": [d["id"] for d in reached]})

    paths = _paths(vulns, entries, f_entry=lambda v: entries.get((v["asset"], _path(v["finding"].endpoint))),
                   nodes=nodes, assets=assets)
    for (src, dst) in {(p["nodes"][i], p["nodes"][i + 1]) for p in paths for i in range(len(p["nodes"]) - 1)
                       if p["kind"] == "chain"}:
        if src.startswith("vuln:") and dst.startswith("vuln:"):
            edge(src, dst, "enables", False)
    verified = [p for p in paths if p["status"] == "verified"]
    summary = {
        "nodes": len(nodes), "edges": len(edges), "paths": len(paths), "verified_paths": len(verified),
        "hypothetical_paths": len(paths) - len(verified),
        "confirmed_vulnerabilities": sum(1 for n in nodes.values() if n["kind"] == "vulnerability" and n["confirmed"]),
        "evidence_backed_vulnerabilities": sum(1 for n in nodes.values()
                                               if n["kind"] == "vulnerability" and n["evidence_backed"]),
        "potential_vulnerabilities": sum(1 for n in nodes.values()
                                         if n["kind"] == "vulnerability" and not n["evidence_backed"]),
        "verified_risk_score": max((p["risk_score"] for p in verified), default=0.0),
        "knowledge_mode": a.knowledge_mode, "authorization_scope": a.authorization_scope,
    }
    return {"nodes": list(nodes.values()), "edges": edges, "paths": paths, "summary": summary,
            "method": "Paths are built from stored findings and evidence only. A path is verified when every "
                      "vulnerability on it has validated-or-stronger evidence; otherwise it is hypothetical and "
                      "excluded from the risk score. In a chain, the link between steps is inferred from the "
                      "finding types, not demonstrated; the chain never scores above its strongest verified step."}


def _paths(vulns: list[dict[str, Any]], entries: dict, *, f_entry, nodes: dict[str, dict[str, Any]],
           assets: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def risk(steps: list[dict[str, Any]], asset_id: str, reaches_data: bool) -> float:
        cvss = max((s["finding"].cvss_score for s in steps), default=0.0)
        crit = CRITICALITY_FACTOR.get((assets.get(asset_id) or {}).get("criticality", "medium"), 0.8)
        impact = 1.0 if reaches_data else 0.85
        return round(min(10.0, cvss * crit * impact), 2)

    def emit(kind: str, steps: list[dict[str, Any]], tail: list[str]) -> None:
        asset_id = steps[-1]["asset"]
        entry = f_entry(steps[0])
        seq = ["attacker", *([entry] if entry else []), *[s["id"] for s in steps], *tail]
        if asset_id in assets and not tail:
            seq.append(f"asset:{asset_id}")
        all_verified = all(s["verified"] for s in steps)
        reaches_data = bool(tail) and all(s["rank"] >= CONFIRMED_MIN_RANK for s in steps if s["data"])
        # Each step of a chain is judged on its own evidence; the link between steps is inferred, never demonstrated,
        # so a chain's risk is that of its strongest verified step and never exceeds what the evidence shows.
        out.append({"kind": kind, "nodes": seq, "status": "verified" if all_verified else "hypothetical",
                    "link": "inferred" if kind == "chain" else "direct",
                    "steps": [{"finding_id": str(s["finding"].id), "title": s["finding"].title,
                               "tier": nodes[s["id"]]["tier"], "evidence_backed": s["verified"]} for s in steps],
                    "reaches_data": reaches_data,
                    "risk_score": risk(steps, asset_id, reaches_data) if all_verified else 0.0,
                    "speculative_score": 0.0 if all_verified else risk(steps, asset_id, bool(tail))})

    by_asset: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for v in vulns:
        by_asset[v["asset"]].append(v)
        if v["finding"].severity.value == "info":
            continue
        emit("direct", [v], v["data"])
    for _asset_id, items in by_asset.items():
        enablers = [v for v in items if v["finding"].type_key in ENABLER_TYPES]
        impacts = [v for v in items if v["finding"].type_key in BOUNDARY_TYPES | DATA_TYPES
                   and v["finding"].type_key not in ENABLER_TYPES]
        for e in enablers[:5]:
            for i in impacts[:5]:
                emit("chain", [e, i], i["data"])
    out.sort(key=lambda p: (p["status"] != "verified", -p["risk_score"], -p["speculative_score"]))
    return out[:100]


def prioritize_risk(db: Session, a: Assessment, graph: dict[str, Any]) -> dict[str, Any]:
    """Risk Analysis Agent: order findings by evidence-based risk; verified-path membership raises priority,
    hypothetical membership never does."""
    on_verified: dict[str, float] = defaultdict(float)
    for p in graph["paths"]:
        if p["status"] == "verified":
            for s in p["steps"]:
                on_verified[s["finding_id"]] = max(on_verified[s["finding_id"]], p["risk_score"])
    vulns = {n["finding_id"]: n for n in graph["nodes"] if n["kind"] == "vulnerability"}
    findings = db.execute(select(Finding).where(Finding.last_assessment_id == a.id)).scalars().all()
    rows = []
    for f in findings:
        n = vulns.get(str(f.id), {})
        score = round(max(f.risk_score, on_verified.get(str(f.id), 0.0)) if n.get("evidence_backed")
                      else min(f.risk_score, 3.0), 2)
        rows.append({"finding_id": str(f.id), "title": f.title, "severity": f.severity.value,
                     "tier": n.get("tier"), "evidence_backed": bool(n.get("evidence_backed")),
                     "on_verified_path": str(f.id) in on_verified, "priority_score": score})
    rows.sort(key=lambda r: (-r["priority_score"], not r["evidence_backed"]))
    return {"verified_risk_score": graph["summary"]["verified_risk_score"], "priorities": rows[:50],
            "statement": "Priority is driven by verified evidence; findings that are only suspected or observed are "
                         "capped and never raised by hypothetical attack chains."}


def graph_for(db: Session, assessment_id: uuid.UUID) -> dict[str, Any]:
    return build_attack_graph(db, db.get(Assessment, assessment_id))
