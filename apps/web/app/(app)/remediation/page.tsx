"use client";
import Link from "next/link";
import { useState } from "react";
import { Card, CardHeader, Empty, ErrorBox, Input, PageHeader, Select, SeverityBadge, Spinner, StatusBadge, Table, Td, Th, Tr, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Finding, Remediation } from "@/lib/types";

const STATUSES = ["open", "in_progress", "ready_for_retest", "wont_fix"];

export default function RemediationPage() {
  const { orgId, can } = useSession();
  const tasks = useApi<Remediation[]>(orgPath(orgId, "/remediation"));
  const findings = useApi<Finding[]>(orgPath(orgId, "/findings"));
  const [filter, setFilter] = useState("");
  const act = useAction();
  const byId = new Map((findings.data ?? []).map((f) => [f.id, f]));
  const shown = (tasks.data ?? []).filter((t) => !filter || t.status === filter);
  const update = (id: string, body: Record<string, unknown>) => act.run(async () => {
    await api(orgPath(orgId, `/remediation/${id}`), { method: "PATCH", body }); tasks.reload();
  });
  return (
    <>
      <PageHeader title="Remediation" subtitle="One task per finding with root cause and fix guidance. Mark tasks ready for retest, then launch a retest from the assessment — only a retest can close a finding." />
      <Card>
        <CardHeader title={`${shown.length} task(s)`} actions={<Select className="w-44" value={filter} onChange={(e) => setFilter(e.target.value)}>
          <option value="">All statuses</option>{STATUSES.map((s) => <option key={s} value={s}>{s.replaceAll("_", " ")}</option>)}</Select>} />
        <ErrorBox message={act.error} />
        {tasks.loading ? <Spinner /> : !shown.length ? <div className="p-4"><Empty title="No remediation tasks" /></div> : (
          <Table>
            <thead><tr><Th>Task</Th><Th>Finding</Th><Th>Status</Th><Th>Due</Th><Th>Created</Th></tr></thead>
            <tbody>{shown.map((t) => {
              const f = byId.get(t.finding_id);
              return (
                <Tr key={t.id}>
                  <Td><p className="text-ink">{t.title}</p>{t.root_cause && <p className="text-[11.5px] text-ink-3">Root cause: {t.root_cause}</p>}</Td>
                  <Td>{f ? <><Link className="hover:text-accent" href={`/findings/${f.id}`}>{f.title}</Link> <SeverityBadge severity={f.severity} /> <StatusBadge status={f.status} /></> : "—"}</Td>
                  <Td>{can("remediation:write") ? (
                    <Select className="w-40" value={t.status} onChange={(e) => update(t.id, { status: e.target.value })}>
                      {STATUSES.map((s) => <option key={s} value={s}>{s.replaceAll("_", " ")}</option>)}</Select>) : <StatusBadge status={t.status} />}</Td>
                  <Td>{can("remediation:write") ? <Input type="date" className="w-36" value={t.due_date?.slice(0, 10) ?? ""}
                    onChange={(e) => update(t.id, { due_date: e.target.value || null })} /> : fmtDate(t.due_date)}</Td>
                  <Td>{fmtDate(t.created_at)}</Td>
                </Tr>);
            })}</tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
