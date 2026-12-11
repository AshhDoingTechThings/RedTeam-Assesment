"use client";
import { OctagonX } from "lucide-react";
import Link from "next/link";
import { TIER_LABEL, TIER_TONE, TIERS_STRONGEST_FIRST as TIERS } from "@/components/attack-paths";
import { ModeBadges } from "@/components/modes";
import { Badge, Button, Card, CardBody, CardHeader, Empty, ErrorBox, KV, Mono, Notice, PageHeader, Spinner, Stat, StatusBadge, Table, Td, Th, Tr, fmtAgo, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useState } from "react";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Engagement, OperatorConsole } from "@/lib/types";

const AUTH_TONE = { valid: "green", expired: "amber", revoked: "red", invalid: "red" } as const;

function EngagementCard({ e, onStop }: { e: Engagement; onStop: () => void }) {
  const { orgId, can } = useSession();
  const act = useAction();
  const perm = e.authorization_scope === "external_discovery" ? "assessment:launch_black_box" : "assessment:launch";
  const budget = e.resources.request_budget;
  return (
    <Card>
      <CardHeader
        title={<Link className="hover:text-accent" href={`/operations/${e.id}`}>{e.name}</Link>}
        subtitle={<><Mono>{e.target || "—"}</Mono> · phase <span className="capitalize">{e.phase}</span> · started {fmtAgo(e.started_at)}</>}
        actions={<>
          <ModeBadges scope={e.authorization_scope} knowledge={e.knowledge_mode} />
          <StatusBadge status={e.status} />
          {can(perm) && (
            <Button size="sm" variant="danger" pending={act.pending} onClick={() => {
              if (window.confirm(`Cancel "${e.name}"? Running tools stop between requests.`)) {
                act.run(async () => { await api(orgPath(orgId, `/assessments/${e.id}/cancel`), { method: "POST" }); onStop(); });
              }
            }}>Cancel</Button>)}
        </>} />
      <CardBody className="space-y-3">
        <ErrorBox message={act.error} />
        <div className="grid gap-3 md:grid-cols-2">
          <KV items={[
            ["Authorization", <span key="a" className="inline-flex items-center gap-1.5">
              <Badge tone={AUTH_TONE[e.authorization.state as keyof typeof AUTH_TONE] ?? "neutral"}>{e.authorization.state}</Badge>
              {e.authorization.signature_valid ? <span className="text-[11px] text-ink-3">signature valid</span> : <span className="text-[11px] text-red-300">signature invalid</span>}
              {e.authorization.expires_at && <span className="text-[11px] text-ink-3">· until {fmtDate(e.authorization.expires_at)}</span>}</span>],
            ["Scope", <Mono key="s">{(e.authorization.allowed_hosts ?? []).join(", ") || e.authorization.detail || "—"}</Mono>],
            ["Limits", e.authorization.rate_limit_rps != null ? `${e.authorization.rate_limit_rps} req/s · concurrency ${e.authorization.max_concurrency}` : "—"],
            ["Resources", `${e.resources.requests_used}${budget ? ` / ${budget}` : ""} requests · ${e.resources.scan_runs} scan runs · ${e.resources.scan_seconds}s`],
          ]} />
          <KV items={[
            ["Agents", Object.entries(e.agents).map(([k, v]) => `${k.replaceAll("_", " ")} ${v}`).join(" · ") || "—"],
            ["Tasks", Object.entries(e.tasks).map(([k, v]) => `${k} ${v}`).join(" · ") || "—"],
            ["Evidence", `${e.evidence_items} item(s)`],
            ["Approvals", e.pending_approvals ? <Badge key="p" tone="amber">{e.pending_approvals} pending</Badge> : "none pending"],
          ]} />
        </div>
        <div>
          <p className="mb-1 text-[11px] font-medium text-ink-2">Findings by evidence tier ({e.findings.total})</p>
          <div className="flex flex-wrap gap-1">
            {TIERS.filter((t) => e.findings.by_tier[t]).map((t) => <Badge key={t} tone={TIER_TONE[t]}>{TIER_LABEL[t]} {e.findings.by_tier[t]}</Badge>)}
            {!e.findings.total && <span className="text-[11.5px] text-ink-3">none yet</span>}
          </div>
        </div>
        {e.running_tools.length > 0 && (
          <Table>
            <thead><tr><Th>Running tool</Th><Th>Agent</Th><Th>Category</Th><Th>Target</Th><Th>Since</Th></tr></thead>
            <tbody>{e.running_tools.map((t) => (
              <Tr key={t.task_id}><Td><Mono>{t.tool}</Mono></Td><Td className="capitalize">{t.agent.replaceAll("_", " ")}</Td>
                <Td>{t.category}</Td><Td><Mono className="break-all">{t.target}</Mono></Td><Td>{fmtAgo(t.started_at)}</Td></Tr>))}
            </tbody>
          </Table>)}
      </CardBody>
    </Card>
  );
}

export default function OperatorConsolePage() {
  const { orgId } = useSession();
  const c = useApi<OperatorConsole>(orgPath(orgId, "/operator/console"), { poll: 4000 });
  const stop = useAction();
  const [result, setResult] = useState("");

  const emergencyStop = () => {
    if (!window.confirm("EMERGENCY STOP: cancel every queued, running and approval-pending assessment in this organization? Nothing is resumed automatically.")) return;
    stop.run(async () => {
      const r = await api<{ count: number }>(orgPath(orgId, "/operator/emergency-stop"), { method: "POST" });
      setResult(`Emergency stop issued: ${r.count} assessment(s) cancelled.`);
      c.reload();
    });
  };

  if (c.loading) return <Spinner />;
  if (c.error || !c.data) return <ErrorBox message={c.error?.message ?? "Console unavailable"} />;
  const d = c.data;
  const running = d.engagements.reduce((n, e) => n + e.running_tools.length, 0);
  return (
    <>
      <PageHeader title="Operator Console" subtitle={`Live view of every active engagement · refreshed ${fmtAgo(d.generated_at)}`}
        actions={d.can_emergency_stop && (
          <Button variant="danger" size="lg" pending={stop.pending} disabled={!d.engagements.length} onClick={emergencyStop}>
            <OctagonX className="h-4 w-4" />Emergency stop · cancel all
          </Button>)} />
      {result && <div className="mb-3"><Notice tone="green">{result}</Notice></div>}
      <ErrorBox message={stop.error} />
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Active engagements" value={d.engagements.length} />
        <Stat label="Running tools" value={running} />
        <Stat label="Approval requests" value={d.approval_requests.length} tone={d.approval_requests.length ? "amber" : undefined} />
        <Stat label="Authorization problems" value={d.engagements.filter((e) => e.authorization.state !== "valid").length}
          tone={d.engagements.some((e) => e.authorization.state !== "valid") ? "red" : undefined} />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          {!d.engagements.length && <Card><CardBody><Empty title="No active engagements">Queued, running and approval-pending assessments appear here.</Empty></CardBody></Card>}
          {d.engagements.map((e) => <EngagementCard key={e.id} e={e} onStop={c.reload} />)}
        </div>
        <div className="space-y-4">
          <Card>
            <CardHeader title="Approval requests" subtitle="Intrusive tasks wait here; nothing is sent until a human decides." />
            <CardBody className="space-y-2">
              {!d.approval_requests.length && <p className="text-[12px] text-ink-3">None pending.</p>}
              {d.approval_requests.map((r) => (
                <Link key={r.id} href={`/operations/${r.assessment_id}`} className="block rounded-md border border-amber-500/30 bg-amber-500/5 p-2 hover:bg-amber-500/10">
                  <p className="text-[12px] text-ink">{r.reason}</p>
                  <p className="text-[11px] text-ink-3">{r.agent.replaceAll("_", " ")} agent · {fmtAgo(r.created_at)}</p>
                </Link>))}
            </CardBody>
          </Card>
          <Card>
            <CardHeader title="Execution log" subtitle="Audit entries for active engagements" />
            <CardBody className="max-h-[560px] space-y-1.5 overflow-y-auto">
              {!d.execution_log.length && <p className="text-[12px] text-ink-3">No entries.</p>}
              {d.execution_log.map((l) => (
                <div key={l.id} className="border-b border-line pb-1.5 text-[11.5px] last:border-0">
                  <span className="text-ink-3">{fmtAgo(l.at)}</span> <Mono>{l.action}</Mono>
                  <span className="text-ink-3"> · {l.actor}</span>
                </div>))}
            </CardBody>
          </Card>
        </div>
      </div>
    </>
  );
}
