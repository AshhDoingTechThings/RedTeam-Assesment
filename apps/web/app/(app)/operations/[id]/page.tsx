"use client";
import { Bot, OctagonX, RotateCcw, Sparkles } from "lucide-react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { AttackPathsPanel } from "@/components/attack-paths";
import { ModeBadges } from "@/components/modes";
import { MODE_TONE } from "@/components/project/scope";
import { Badge, Button, Card, CardBody, CardHeader, Empty, ErrorBox, Input, Mono, Notice, PageHeader, SeverityBadge, Spinner, Stat, StatusBadge, Table, Td, Th, Tr, VerificationBadge, fmtAgo, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { ActivityEntry, Approval, Assessment, AssessmentDetail, Finding, Report, Task } from "@/lib/types";

const LIVE = new Set(["queued", "planning", "running"]);

function ApprovalCard({ approval, task, onDecided }: { approval: Approval; task?: Task; onDecided: () => void }) {
  const { orgId, can } = useSession();
  const [comment, setComment] = useState("");
  const act = useAction();
  const decide = (approve: boolean) => act.run(async () => {
    await api(orgPath(orgId, `/approvals/${approval.id}/decision`), { body: { approve, comment } });
    onDecided();
  });
  return (
    <div className="rounded-md border border-amber-500/30 bg-amber-500/5 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone="amber">approval required</Badge>
        {task && <><Mono>{task.tool}</Mono><Badge tone={MODE_TONE[task.mode as keyof typeof MODE_TONE] ?? "neutral"}>{task.mode}</Badge><span className="text-[12px] text-ink-2">{task.category}</span></>}
      </div>
      <p className="mt-1.5 text-[12.5px] text-ink">{approval.reason}</p>
      {task && <p className="mt-1 text-[11.5px] text-ink-3">Target <Mono>{task.target}</Mono> · requested by {approval.requested_by_agent} agent · {task.rationale}</p>}
      {can("assessment:approve") ? (
        <div className="mt-2 flex gap-2">
          <Input placeholder="Decision comment (recorded in the audit log)" value={comment} onChange={(e) => setComment(e.target.value)} />
          <Button variant="success" pending={act.pending} onClick={() => decide(true)}>Approve</Button>
          <Button variant="danger" pending={act.pending} onClick={() => decide(false)}>Reject</Button>
        </div>
      ) : <p className="mt-2 text-[11.5px] text-ink-3">An admin or owner must decide.</p>}
      <ErrorBox message={act.error} />
    </div>
  );
}

function ActivityFeed({ assessmentId, live }: { assessmentId: string; live: boolean }) {
  const { orgId } = useSession();
  const [rows, setRows] = useState<ActivityEntry[]>([]);
  const last = useRef(0);
  useEffect(() => {
    let alive = true;
    const pull = async () => {
      try {
        const r = await api<ActivityEntry[]>(orgPath(orgId, `/assessments/${assessmentId}/activity?after=${last.current}`));
        if (alive && r.length) {
          last.current = r[r.length - 1].id;
          setRows((x) => [...x, ...r].slice(-400));
        }
      } catch { /* transient */ }
    };
    pull();
    const t = setInterval(pull, live ? 2500 : 15000);
    return () => { alive = false; clearInterval(t); };
  }, [orgId, assessmentId, live]);
  return (
    <ol className="max-h-[420px] space-y-1 overflow-y-auto pr-1">
      {!rows.length && <li className="text-[12px] text-ink-3">No activity yet.</li>}
      {[...rows].reverse().map((r) => (
        <li key={r.id} className="flex gap-2 border-b border-line/50 pb-1 text-[12px]">
          <span className="w-20 shrink-0 whitespace-nowrap text-ink-3 tabular-nums">{new Date(r.at).toLocaleTimeString()}</span>
          {r.actor_type === "agent" ? <Bot className="mt-0.5 h-3 w-3 shrink-0 text-accent" /> : <span className="w-3" />}
          <span className="min-w-0">
            <span className="text-ink">{r.action}</span> <span className="text-ink-3">{r.actor_type === "agent" ? `${r.actor} agent` : r.actor_type}</span>
            {Object.keys(r.details ?? {}).length > 0 && <span className="block truncate text-[11px] text-ink-3">{JSON.stringify(r.details)}</span>}
          </span>
        </li>))}
    </ol>
  );
}

function Reports({ assessment }: { assessment: Assessment }) {
  const { orgId, can } = useSession();
  const reports = useApi<Report[]>(orgPath(orgId, "/reports"));
  const act = useAction();
  const mine = (reports.data ?? []).filter((r) => r.assessment_id === assessment.id);
  return (
    <Card>
      <CardHeader title="Reports" actions={can("report:generate") && ["pdf", "html", "json"].map((fmt) => (
        <Button key={fmt} size="sm" pending={act.pending} disabled={assessment.status !== "completed"}
          onClick={() => act.run(async () => { await api(orgPath(orgId, `/assessments/${assessment.id}/reports`), { body: { format: fmt } }); reports.reload(); })}>
          {fmt.toUpperCase()}</Button>))} />
      <CardBody>
        {assessment.status !== "completed" && <p className="mb-2 text-[11.5px] text-ink-3">Reports can be generated once the assessment completes.</p>}
        <ErrorBox message={act.error} />
        {mine.length === 0 ? <p className="text-[12px] text-ink-3">No reports generated.</p> : (
          <ul className="space-y-1">{mine.map((r) => (
            <li key={r.id} className="flex items-center justify-between text-[12px]">
              <span><Badge>{r.format}</Badge> <Mono>{r.sha256.slice(0, 16)}…</Mono> <span className="text-ink-3">{fmtAgo(r.created_at)}</span></span>
              <a className="text-accent hover:underline" href={orgPath(orgId, `/reports/${r.id}/download`)}>Download</a>
            </li>))}
          </ul>
        )}
      </CardBody>
    </Card>
  );
}

export default function OperationPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const { orgId, can } = useSession();
  const [poll, setPoll] = useState(3000);
  const detail = useApi<AssessmentDetail>(orgPath(orgId, `/assessments/${id}`), { poll });
  const findings = useApi<Finding[]>(orgPath(orgId, `/findings?assessment_id=${id}`), { poll: poll * 2 });
  const act = useAction();
  const status = detail.data?.assessment.status;
  useEffect(() => { setPoll(status && !LIVE.has(status) && status !== "awaiting_approval" ? 30000 : 3000); }, [status]);

  if (detail.loading) return <Spinner />;
  if (detail.error || !detail.data) return <ErrorBox message={detail.error?.message ?? "Assessment not found"} />;
  const { assessment: a, tasks, approvals, agent_run: run } = detail.data;
  const live = LIVE.has(a.status);
  const pending = approvals.filter((x) => x.status === "pending");
  const taskById = new Map(tasks.map((t) => [t.id, t]));
  const done = tasks.filter((t) => ["succeeded", "failed", "blocked", "skipped", "cancelled", "rejected"].includes(t.status)).length;
  const summary = run?.summary;
  const launchPerm = a.assessment_mode === "external_black_box" ? "assessment:launch_black_box" : "assessment:launch";

  return (
    <>
      <PageHeader title={a.name} subtitle={<>{a.objective || "No objective provided"} · started {fmtDate(a.started_at)}{a.retest_of_id && <> · retest of <Link className="text-accent" href={`/operations/${a.retest_of_id}`}>previous run</Link></>}</>}
        actions={<>
          <ModeBadges scope={a.authorization_scope} knowledge={a.knowledge_mode} />
          <StatusBadge status={a.status} />
          {(live || a.status === "awaiting_approval") && can(launchPerm) && (
            <Button variant="danger" pending={act.pending} onClick={() => {
              if (window.confirm("Emergency stop: cancel all running and queued tasks for this assessment?")) {
                act.run(async () => { await api(orgPath(orgId, `/assessments/${a.id}/cancel`), { method: "POST" }); detail.reload(); });
              }
            }}><OctagonX className="h-3.5 w-3.5" />Emergency stop</Button>)}
          {a.status === "completed" && can(launchPerm) && (findings.data ?? []).some((f) => f.status === "open") && (
            <Button pending={act.pending} onClick={() => act.run(async () => {
              const r = await api<Assessment>(orgPath(orgId, `/assessments/${a.id}/retest`), { method: "POST" });
              router.push(`/operations/${r.id}`);
            })}><RotateCcw className="h-3.5 w-3.5" />Retest open findings</Button>)}
        </>} />
      <ErrorBox message={act.error} />
      {a.authorization_scope === "external_discovery" && (
        <div className="mb-3"><Notice>External Discovery (Black Box): passive, unauthenticated observation of <span className="font-mono">{a.target_host}</span> under a server-signed scope. Results are indicators; none is reported as exploited.</Notice></div>)}
      {a.status_detail && <div className="mb-3"><Notice tone={a.status === "failed" ? "amber" : "blue"}>{a.status_detail}</Notice></div>}

      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-5">
        <Stat label="Phase" value={<span className="text-base capitalize">{run?.phase ?? "—"}</span>} hint={run ? `planner: ${run.llm_provider === "none" ? "deterministic" : run.llm_provider}` : undefined} />
        <Stat label="Tasks" value={`${done}/${tasks.length}`} hint="finished / planned" />
        <Stat label="Requests" value={a.request_count} hint="against the budget" />
        <Stat label="Findings" value={findings.data?.length ?? 0} tone={findings.data?.length ? "amber" : undefined} />
        <Stat label="Approvals" value={pending.length} hint="pending" tone={pending.length ? "amber" : undefined} />
      </div>

      {pending.length > 0 && (
        <Card className="mb-4"><CardHeader title="Human approval required" subtitle="These tasks are paused. Nothing is sent to the target until a decision is made." />
          <CardBody className="space-y-2">{pending.map((p) => <ApprovalCard key={p.id} approval={p} task={taskById.get(p.agent_task_id)} onDecided={() => detail.reload()} />)}</CardBody>
        </Card>)}

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Card>
            <CardHeader title="Agent task board" subtitle="Every task passed the policy engine; reasons are shown for blocked or skipped work." />
            <Table>
              <thead><tr><Th>Agent</Th><Th>Tool · category</Th><Th>Mode</Th><Th>Status</Th><Th>Result / reason</Th></tr></thead>
              <tbody>{tasks.map((t) => {
                const rs = t.result_summary ?? {};
                const reason = (rs.error as string) || (["blocked", "skipped", "rejected"].includes(t.status) ? t.policy_decision.reasons?.[0] : "");
                return (
                  <Tr key={t.id}>
                    <Td className="capitalize">{t.agent.replaceAll("_", " ")}</Td>
                    <Td><Mono>{t.tool}</Mono><p className="text-[11.5px] text-ink-3">{t.category}</p></Td>
                    <Td><Badge tone={MODE_TONE[t.mode as keyof typeof MODE_TONE] ?? "neutral"}>{t.mode.replace("_", " ")}</Badge></Td>
                    <Td><StatusBadge status={t.status} /></Td>
                    <Td className="max-w-sm text-[11.5px]">{reason ? <span className="text-ink-3">{reason}</span> :
                      t.status === "succeeded" ? <span>{String(rs.findings ?? 0)} finding(s) · {String(rs.requests ?? 0)} req</span> : <span className="text-ink-3">{t.rationale}</span>}</Td>
                  </Tr>);
              })}</tbody>
            </Table>
          </Card>
          <Card>
            <CardHeader title="Coverage" subtitle="Untested areas are listed separately and never counted as passed." />
            <Table>
              <thead><tr><Th>Category</Th><Th>Coverage</Th><Th className="text-right">Findings</Th><Th className="text-right">Checks passed</Th><Th>Notes</Th></tr></thead>
              <tbody>{(run?.coverage ?? []).map((c) => (
                <Tr key={c.category}>
                  <Td className="text-ink">{c.label}</Td>
                  <Td><StatusBadge status={c.status} /></Td>
                  <Td className="text-right tabular-nums">{c.findings}</Td>
                  <Td className="text-right tabular-nums">{c.checks_passed}</Td>
                  <Td className="text-[11.5px] text-ink-3">{c.reasons.join("; ")}</Td>
                </Tr>))}
                {!run?.coverage?.length && <Tr><Td colSpan={5} className="text-ink-3">Coverage is computed during verification.</Td></Tr>}
              </tbody>
            </Table>
          </Card>
          <AttackPathsPanel assessmentId={a.id} live={live} />
          <Card>
            <CardHeader title="Findings from this assessment" actions={<Link className="text-[11.5px] text-accent hover:underline" href={`/findings?assessment=${a.id}`}>Open in Vulnerabilities</Link>} />
            {!(findings.data ?? []).length ? <div className="p-4"><Empty title={live ? "Assessment in progress" : "No findings"} /></div> : (
              <Table>
                <thead><tr><Th>Finding</Th><Th>Severity</Th><Th>Verification</Th><Th>Endpoint</Th></tr></thead>
                <tbody>{(findings.data ?? []).map((f) => (
                  <Tr key={f.id}>
                    <Td><Link href={`/findings/${f.id}`} className="text-ink hover:text-accent">{f.title}</Link></Td>
                    <Td><SeverityBadge severity={f.severity} /></Td><Td><VerificationBadge value={f.verification} /></Td>
                    <Td><Mono className="break-all">{f.endpoint}</Mono></Td>
                  </Tr>))}
                </tbody>
              </Table>
            )}
          </Card>
        </div>
        <div className="space-y-4">
          {summary && (
            <Card>
              <CardHeader title="Executive summary" subtitle={`Source: ${summary.source}`} />
              <CardBody className="space-y-3 text-[12.5px] text-ink-2">
                <p>{summary.summary}</p>
                {summary.ai_narrative && (
                  <div className="rounded-md border border-line-strong p-3">
                    <p className="flex items-center gap-1 text-[11px] font-medium text-violet-300"><Sparkles className="h-3 w-3" />AI-generated narrative ({summary.ai_narrative.provider})</p>
                    <p className="mt-0.5 text-[11px] text-ink-3">{summary.ai_narrative.notice}</p>
                    <p className="mt-1.5">{summary.ai_narrative.summary}</p>
                  </div>)}
              </CardBody>
            </Card>)}
          {run?.plan_rationale && (
            <Card><CardHeader title="Chief agent plan rationale" />
              <CardBody><p className="whitespace-pre-wrap text-[12px] text-ink-2">{run.plan_rationale}</p></CardBody></Card>)}
          <Reports assessment={a} />
          <Card><CardHeader title="Live activity" subtitle={live ? "Updating every few seconds" : "Audit trail for this assessment"} />
            <CardBody><ActivityFeed assessmentId={a.id} live={live || a.status === "awaiting_approval"} /></CardBody></Card>
        </div>
      </div>
    </>
  );
}
