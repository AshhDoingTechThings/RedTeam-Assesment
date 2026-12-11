"use client";
import Link from "next/link";
import { useState } from "react";
import { Badge, Button, Card, CardBody, CardHeader, Empty, ErrorBox, Notice, Spinner, Stat, type Tone } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { AttackPath, AttackPathGraph } from "@/lib/types";

/** Evidence tiers, weakest first (services/api/redteam/evidence/tiers.py). */
export const TIER_LABEL: Record<string, string> = {
  suspected_vulnerability: "Suspected", observed_exposure: "Observed exposure", validated_vulnerability: "Validated",
  confirmed_synthetic_access: "Confirmed (synthetic access)", confirmed_business_impact: "Confirmed (business impact)",
};
export const TIER_TONE: Record<string, Tone> = {
  suspected_vulnerability: "neutral", observed_exposure: "blue", validated_vulnerability: "amber",
  confirmed_synthetic_access: "orange", confirmed_business_impact: "red",
};
export const TIERS_STRONGEST_FIRST = Object.keys(TIER_LABEL).reverse();

function PathRow({ p }: { p: AttackPath }) {
  const verified = p.status === "verified";
  return (
    <div className={verified ? "rounded-md border border-red-500/30 bg-red-500/5 p-3" : "rounded-md border border-dashed border-line p-3"}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge tone={verified ? "red" : "neutral"}>{verified ? "verified path" : "hypothetical path"}</Badge>
        <span className="text-[11.5px] capitalize text-ink-2">{p.kind.replaceAll("_", " ")}</span>
        {p.reaches_data && <Badge tone="violet">reaches data</Badge>}
        {p.link === "inferred" && <span className="text-[11px] text-ink-3">steps evidenced · link inferred</span>}
        <span className="ml-auto text-[11.5px] tabular-nums text-ink-2">
          {verified ? <>risk <span className="font-semibold text-ink">{p.risk_score.toFixed(1)}</span></>
            : <>risk 0 · speculative {p.speculative_score.toFixed(1)}</>}
        </span>
      </div>
      <ol className="mt-2 space-y-1">
        {p.steps.map((s, i) => (
          <li key={`${s.finding_id}-${i}`} className="flex flex-wrap items-center gap-2 text-[12px]">
            <span className="w-4 text-right text-ink-3">{i + 1}.</span>
            <Link className="text-ink hover:text-accent" href={`/findings/${s.finding_id}`}>{s.title}</Link>
            <Badge tone={TIER_TONE[s.tier] ?? "neutral"}>{TIER_LABEL[s.tier] ?? s.tier}</Badge>
            {!s.evidence_backed && <span className="text-[11px] text-ink-3">not evidence-backed</span>}
          </li>))}
      </ol>
    </div>
  );
}

/** Attack paths of one assessment, built server-side from stored findings and evidence only. */
export function AttackPathsPanel({ assessmentId, live }: { assessmentId: string; live: boolean }) {
  const { orgId } = useSession();
  const [all, setAll] = useState(false);
  const g = useApi<AttackPathGraph>(orgPath(orgId, `/assessments/${assessmentId}/attack-graph`), { poll: live ? 15000 : undefined });
  if (g.loading) return <Card><CardBody><Spinner label="Building attack paths" /></CardBody></Card>;
  if (g.error) return <Card><CardBody><ErrorBox message={g.error.message} /></CardBody></Card>;
  if (!g.data) return null;
  const { summary, paths } = g.data;
  const verified = paths.filter((p) => p.status === "verified");
  const hypothetical = paths.filter((p) => p.status !== "verified");
  return (
    <Card>
      <CardHeader title="Attack paths" subtitle="A path is verified only when every step is backed by validated or confirmed evidence. Hypothetical paths never add to the risk score." />
      <CardBody className="space-y-3">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Stat label="Verified risk" value={summary.verified_risk_score.toFixed(1)} tone={summary.verified_risk_score ? "red" : undefined} hint="from verified paths only" />
          <Stat label="Verified paths" value={summary.verified_paths} tone={summary.verified_paths ? "red" : undefined} />
          <Stat label="Hypothetical paths" value={summary.hypothetical_paths} hint="need validation" />
          <Stat label="Evidence-backed" value={`${summary.evidence_backed_vulnerabilities}/${summary.evidence_backed_vulnerabilities + summary.potential_vulnerabilities}`} hint="vulnerabilities" />
        </div>
        {!paths.length && <Empty title={live ? "Paths appear as findings are verified" : "No attack paths"} />}
        {(all ? verified : verified.slice(0, 6)).map((p, i) => <PathRow key={`v${i}`} p={p} />)}
        {hypothetical.length > 0 && (
          <>
            <Notice>Hypothetical paths chain findings that are only suspected or observed. They are leads for authorized validation, not demonstrated compromise.</Notice>
            {(all ? hypothetical : hypothetical.slice(0, 4)).map((p, i) => <PathRow key={`h${i}`} p={p} />)}
          </>)}
        {(verified.length > 6 || hypothetical.length > 4) && (
          <Button size="sm" onClick={() => setAll(!all)}>{all ? "Show top paths only" : `Show all ${paths.length} paths`}</Button>)}
        <p className="text-[11px] text-ink-3">{g.data.method}</p>
      </CardBody>
    </Card>
  );
}
