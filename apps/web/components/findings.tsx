"use client";
import Link from "next/link";
import { useMemo, useState } from "react";
import { RecordModeBadges } from "@/components/modes";
import { Badge, Card, CardHeader, Empty, ErrorBox, Mono, Select, SeverityBadge, Spinner, StatusBadge, Table, Td, Th, Tr, VerificationBadge, fmtAgo } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Assessment, AssessmentDetail, Category, Finding } from "@/lib/types";

const EXPOSURE: Record<string, string> = {
  suspected_exposure: "Suspected exposure",
  configuration_weakness: "Configuration weakness",
  confirmed_authorization_failure: "Confirmed authorization failure",
  verified_synthetic_data_access: "Verified synthetic data access",
  unverified: "Unverified",
};
export const exposureLabel = (k: string | null) => (k ? EXPOSURE[k] ?? k : "—");

export function FindingsTable({ findings, compact }: { findings: Finding[]; compact?: boolean }) {
  if (!findings.length) return <div className="p-4"><Empty title="No findings match" /></div>;
  return (
    <Table>
      <thead><tr><Th>Finding</Th><Th>Severity</Th><Th>Verification</Th>{!compact && <Th>Confidence</Th>}<Th>Status</Th>{!compact && <Th>Exposure class</Th>}<Th className="text-right">Risk</Th><Th>Last seen</Th></tr></thead>
      <tbody>{findings.map((f) => (
        <Tr key={f.id}>
          <Td>
            <Link href={`/findings/${f.id}`} className="font-medium text-ink hover:text-accent">{f.title}</Link>
            <p className="text-[11.5px] text-ink-3">{f.category} · <Mono className="break-all">{f.endpoint}</Mono>{f.cwe && ` · ${f.cwe}`}{f.occurrences > 1 && ` · ${f.occurrences}×`}</p>
          </Td>
          <Td><SeverityBadge severity={f.severity} /><p className="mt-0.5 text-[11px] tabular-nums text-ink-3">CVSS {f.cvss_score.toFixed(1)}</p></Td>
          <Td><VerificationBadge value={f.verification} />{f.assessment_mode && <div className="mt-1"><RecordModeBadges mode={f.assessment_mode} knowledge={f.knowledge_mode} /></div>}</Td>
          {!compact && <Td className="capitalize">{f.confidence}</Td>}
          <Td><StatusBadge status={f.status} />{f.retest_result && <Badge tone="violet" className="ml-1">retest: {f.retest_result}</Badge>}</Td>
          {!compact && <Td className="text-[11.5px]">{exposureLabel(f.exposure_class)}</Td>}
          <Td className="text-right tabular-nums">{f.risk_score.toFixed(1)}</Td>
          <Td>{fmtAgo(f.last_seen)}</Td>
        </Tr>))}
      </tbody>
    </Table>
  );
}

export function FindingFilters({ value, onChange }: { value: Record<string, string>; onChange: (v: Record<string, string>) => void }) {
  const set = (k: string) => (e: React.ChangeEvent<HTMLSelectElement>) => onChange({ ...value, [k]: e.target.value });
  return (
    <div className="flex flex-wrap gap-2">
      <Select className="w-36" value={value.severity ?? ""} onChange={set("severity")} aria-label="Severity">
        <option value="">All severities</option>{["critical", "high", "medium", "low", "info"].map((s) => <option key={s}>{s}</option>)}
      </Select>
      <Select className="w-40" value={value.verification ?? ""} onChange={set("verification")} aria-label="Verification">
        <option value="">All verification</option>{["confirmed", "validated", "suspected", "unverified"].map((s) => <option key={s}>{s}</option>)}
      </Select>
      <Select className="w-40" value={value.status ?? ""} onChange={set("status")} aria-label="Status">
        <option value="">All statuses</option>{["open", "in_remediation", "fixed", "accepted_risk", "false_positive"].map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
      </Select>
    </div>
  );
}

/** Domain view (Authentication, API, Database, Data exposure, Cloud): latest real coverage + matching findings. */
export function DomainView({ categories, intro }: { categories: string[]; intro: React.ReactNode }) {
  const { orgId } = useSession();
  const [filters, setFilters] = useState<Record<string, string>>({ status: "open" });
  const all = useApi<Finding[]>(orgPath(orgId, "/findings"));
  const catalog = useApi<Category[]>("/api/v1/catalog/categories");
  const assessments = useApi<Assessment[]>(orgPath(orgId, "/assessments"));
  const latest = (assessments.data ?? []).find((a) => a.status === "completed" && a.categories.some((c) => categories.includes(c)));
  const detail = useApi<AssessmentDetail>(latest ? orgPath(orgId, `/assessments/${latest.id}`) : null);
  const findings = useMemo(() => (all.data ?? []).filter((f) => categories.includes(f.category)
    && (!filters.severity || f.severity === filters.severity) && (!filters.verification || f.verification === filters.verification)
    && (!filters.status || f.status === filters.status)), [all.data, categories, filters]);
  const coverage = (detail.data?.agent_run?.coverage ?? []).filter((c) => categories.includes(c.category));
  const cats = (catalog.data ?? []).filter((c) => categories.includes(c.key));

  return (
    <div className="space-y-4">
      <div className="text-[12.5px] text-ink-3">{intro}</div>
      <Card>
        <CardHeader title="Test coverage" subtitle={latest ? <>From the latest completed assessment covering this area: <Link className="text-accent" href={`/operations/${latest.id}`}>{latest.name}</Link></> : "No completed assessment has covered this area yet — it is untested, not passed."} />
        <Table>
          <thead><tr><Th>Check family</Th><Th>Mode</Th><Th>Coverage</Th><Th className="text-right">Findings</Th><Th>Notes</Th><Th>References</Th></tr></thead>
          <tbody>{cats.map((c) => {
            const row = coverage.find((r) => r.category === c.key);
            return (
              <Tr key={c.key}>
                <Td><p className="text-ink">{c.label}</p><p className="text-[11.5px] text-ink-3">{c.description}</p></Td>
                <Td>{c.mode.replace("_", " ")}</Td>
                <Td><StatusBadge status={row?.status ?? "not_tested"} /></Td>
                <Td className="text-right tabular-nums">{row?.findings ?? "—"}</Td>
                <Td className="text-[11.5px] text-ink-3">{row?.reasons.join("; ") || (row ? `${row.checks_passed} check(s) passed` : "")}</Td>
                <Td className="text-[11px] text-ink-3">{c.references.join(", ")}</Td>
              </Tr>);
          })}</tbody>
        </Table>
      </Card>
      <Card>
        <CardHeader title="Findings" actions={<FindingFilters value={filters} onChange={setFilters} />} />
        {all.loading ? <Spinner /> : all.error ? <div className="p-4"><ErrorBox message={all.error.message} /></div> : <FindingsTable findings={findings} />}
      </Card>
    </div>
  );
}
