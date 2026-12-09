"use client";
import Link from "next/link";
import { BarList, ChartCard, TrendArea } from "@/components/charts";
import { Button, Card, CardHeader, Empty, ErrorBox, PageHeader, SeverityBadge, Spinner, Stat, StatusBadge, Table, Td, Th, Tr, VerificationBadge, fmtAgo } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Dashboard, Severity } from "@/lib/types";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

function last30(trend: Dashboard["trend"]) {
  const byDate = new Map(trend.map((t) => [t.date, SEVERITIES.reduce((s, k) => s + (t[k] ?? 0), 0)]));
  const out: { date: string; value: number }[] = [];
  for (let i = 29; i >= 0; i--) {
    const d = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
    out.push({ date: d, value: byDate.get(d) ?? 0 }); // a day without new findings is a real zero
  }
  return out;
}

export default function Overview() {
  const { orgId, org, can } = useSession();
  const { data, error, loading } = useApi<Dashboard>(orgPath(orgId, "/dashboard"), { poll: 20000 });
  if (loading) return <Spinner />;
  if (error || !data) return <ErrorBox message={error?.message ?? "Dashboard unavailable"} />;
  const c = data.counts;
  const sev = SEVERITIES.map((s) => ({ name: s.charAt(0).toUpperCase() + s.slice(1), value: data.severity[s] ?? 0 }));
  const cats = Object.entries(data.by_category).map(([name, value]) => ({ name, value }));
  const trend = last30(data.trend);
  const noFindings = c.open_findings === 0;

  return (
    <>
      <PageHeader title="Security overview" subtitle={`${org.org_name} — posture across all authorized assets. Figures come only from completed, evidence-backed assessments.`}
        actions={can("assessment:launch") && <Link href="/operations/new"><Button variant="primary">New assessment</Button></Link>} />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-8">
        <Stat label="Open findings" value={c.open_findings} tone={c.open_findings ? "amber" : undefined} />
        <Stat label="Confirmed" value={c.confirmed_findings} hint="proven with evidence" tone={c.confirmed_findings ? "red" : undefined} />
        <Stat label="Critical / high" value={(data.severity.critical ?? 0) + (data.severity.high ?? 0)} />
        <Stat label="Running" value={c.running_assessments} hint="assessments" />
        <Stat label="Approvals" value={c.pending_approvals} hint="awaiting decision" tone={c.pending_approvals ? "amber" : undefined} />
        <Stat label="Assets" value={c.assets} hint={`${c.verified_assets} ownership-verified`} />
        <Stat label="Projects" value={c.projects} />
        <Stat label="Authorizations" value={c.active_authorizations} hint="active, signed" tone={c.active_authorizations ? "green" : undefined} />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <ChartCard title="Open findings by severity" columns={["Severity", "Open findings"]} rows={sev.map((s) => [s.name, s.value])} empty={noFindings}>
          <BarList data={sev} />
        </ChartCard>
        <ChartCard title="New findings — last 30 days" subtitle="First-seen date, all severities" columns={["Date", "New findings"]}
          rows={trend.filter((t) => t.value).map((t) => [t.date, t.value])} empty={noFindings && trend.every((t) => !t.value)}>
          <TrendArea data={trend} />
        </ChartCard>
        <ChartCard title="Open findings by test category" columns={["Category", "Open findings"]} rows={cats.map((x) => [x.name, x.value])} empty={!cats.length}>
          <BarList data={cats} />
        </ChartCard>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader title="Top risks" subtitle="Ranked by risk score (CVSS × asset criticality × verification)" actions={<Link className="text-[11.5px] text-accent hover:underline" href="/findings">All vulnerabilities</Link>} />
          {data.top_risks.length === 0 ? <div className="p-4"><Empty title="No open findings" /></div> : (
            <Table>
              <thead><tr><Th>Finding</Th><Th>Severity</Th><Th>Verification</Th><Th className="text-right">Risk</Th></tr></thead>
              <tbody>{data.top_risks.map((f) => (
                <Tr key={f.id}>
                  <Td><Link href={`/findings/${f.id}`} className="text-ink hover:text-accent">{f.title}</Link></Td>
                  <Td><SeverityBadge severity={f.severity} /></Td>
                  <Td><VerificationBadge value={f.verification} /></Td>
                  <Td className="text-right tabular-nums">{f.risk_score.toFixed(1)}</Td>
                </Tr>))}
              </tbody>
            </Table>
          )}
        </Card>
        <Card>
          <CardHeader title="Recent assessments" actions={<Link className="text-[11.5px] text-accent hover:underline" href="/operations">Operations</Link>} />
          {data.recent_assessments.length === 0 ? (
            <div className="p-4"><Empty title="No assessments yet">Register a project and asset, verify ownership, sign an authorization, then launch.</Empty></div>
          ) : (
            <Table>
              <thead><tr><Th>Assessment</Th><Th>Status</Th><Th className="text-right">Requests</Th><Th>Started</Th></tr></thead>
              <tbody>{data.recent_assessments.map((a) => (
                <Tr key={a.id}>
                  <Td><Link href={`/operations/${a.id}`} className="text-ink hover:text-accent">{a.name}</Link></Td>
                  <Td><StatusBadge status={a.status} /></Td>
                  <Td className="text-right tabular-nums">{a.request_count}</Td>
                  <Td>{fmtAgo(a.created_at)}</Td>
                </Tr>))}
              </tbody>
            </Table>
          )}
        </Card>
      </div>
    </>
  );
}
