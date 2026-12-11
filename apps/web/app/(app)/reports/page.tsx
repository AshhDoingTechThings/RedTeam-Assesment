"use client";
import { useState } from "react";
import { RecordModeBadges } from "@/components/modes";
import { Badge, Button, Card, CardHeader, Empty, ErrorBox, Mono, PageHeader, Select, Spinner, Table, Td, Th, Tr, fmtBytes, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Assessment, Report } from "@/lib/types";

export default function ReportsPage() {
  const { orgId, can } = useSession();
  const reports = useApi<Report[]>(orgPath(orgId, "/reports"));
  const assessments = useApi<Assessment[]>(orgPath(orgId, "/assessments"));
  const completed = (assessments.data ?? []).filter((a) => a.status === "completed");
  const [aid, setAid] = useState("");
  const [fmt, setFmt] = useState("pdf");
  const act = useAction();
  const aname = (id: string) => assessments.data?.find((a) => a.id === id)?.name ?? id.slice(0, 8);
  return (
    <>
      <PageHeader title="Reports" subtitle="PDF, HTML and JSON reports with 20 sections: scope, signed authorization, methodology, coverage (untested areas separated from passed), vulnerability register, verified evidence, risk analysis, remediation and retest results." />
      {can("report:generate") && (
        <Card className="mb-4">
          <div className="flex flex-wrap items-end gap-2 p-4">
            <label className="flex-1"><span className="mb-1 block text-[11.5px] text-ink-2">Completed assessment</span>
              <Select value={aid} onChange={(e) => setAid(e.target.value)}><option value="">Select</option>{completed.map((a) => <option key={a.id} value={a.id}>{a.name} — {fmtDate(a.completed_at)}</option>)}</Select></label>
            <label><span className="mb-1 block text-[11.5px] text-ink-2">Format</span>
              <Select value={fmt} onChange={(e) => setFmt(e.target.value)}><option value="pdf">PDF</option><option value="html">HTML</option><option value="json">JSON</option></Select></label>
            <Button variant="primary" disabled={!aid} pending={act.pending} onClick={() => act.run(async () => {
              await api(orgPath(orgId, `/assessments/${aid}/reports`), { body: { format: fmt } }); reports.reload();
            })}>Generate report</Button>
          </div>
          <div className="px-4 pb-3"><ErrorBox message={act.error} /></div>
        </Card>)}
      <Card>
        <CardHeader title="Generated reports" subtitle="Stored encrypted; the SHA-256 lets recipients verify the file they received." />
        {reports.loading ? <Spinner /> : !reports.data?.length ? <div className="p-4"><Empty title="No reports yet" /></div> : (
          <Table>
            <thead><tr><Th>Assessment</Th><Th>Mode</Th><Th>Format</Th><Th>SHA-256</Th><Th>Size</Th><Th>Generated</Th><Th /></tr></thead>
            <tbody>{reports.data.map((r) => (
              <Tr key={r.id}>
                <Td className="text-ink">{aname(r.assessment_id)}</Td><Td><RecordModeBadges mode={r.assessment_mode} knowledge={r.knowledge_mode} /></Td><Td><Badge>{r.format.toUpperCase()}</Badge></Td>
                <Td><Mono>{r.sha256.slice(0, 24)}…</Mono></Td><Td className="tabular-nums">{fmtBytes(r.size_bytes)}</Td><Td>{fmtDate(r.created_at)}</Td>
                <Td className="text-right"><a className="text-accent hover:underline" href={orgPath(orgId, `/reports/${r.id}/download`)}>Download</a></Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
