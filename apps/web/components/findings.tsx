"use client";
import Link from "next/link";
import { useMemo, useState } from "react";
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
          <Td><VerificationBadge value={f.verification} /></Td>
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
