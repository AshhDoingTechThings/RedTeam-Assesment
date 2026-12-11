"use client";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { EvidenceViewer } from "@/components/evidence";
import { exposureLabel } from "@/components/findings";
import { RecordModeBadges } from "@/components/modes";
import { Button, Card, CardBody, CardHeader, ErrorBox, Field, KV, Mono, Notice, PageHeader, Select, SeverityBadge, Spinner, StatusBadge, Textarea, VerificationBadge, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Evidence, Finding, Remediation } from "@/lib/types";

interface FindingDetail { finding: Finding; evidence?: Evidence[]; remediation_tasks: Remediation[] }

export default function FindingPage() {
  const { id } = useParams<{ id: string }>();
  const { orgId, can } = useSession();
  const d = useApi<FindingDetail>(orgPath(orgId, `/findings/${id}`));
  const [status, setStatus] = useState("");
  const [comment, setComment] = useState("");
  const act = useAction();
  if (d.loading) return <Spinner />;
  if (d.error || !d.data) return <ErrorBox message={d.error?.message ?? "Finding not found"} />;
  const f = d.data.finding;

  return (
    <>
      <PageHeader title={f.title} subtitle={<>{f.category} · first seen {fmtDate(f.first_seen)} · last seen {fmtDate(f.last_seen)} · {f.occurrences} occurrence(s)</>}
        actions={<><RecordModeBadges mode={f.assessment_mode} knowledge={f.knowledge_mode} /><SeverityBadge severity={f.severity} /><VerificationBadge value={f.verification} /><StatusBadge status={f.status} /></>} />
      {f.verification === "suspected" && <div className="mb-3"><Notice tone="amber">Suspected: an indicator was observed but exploitation was not proven. Treat as a lead requiring confirmation, not as a successful exploit.</Notice></div>}
      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Card><CardHeader title="Description" />
            <CardBody className="space-y-3 text-[12.5px] text-ink-2">
              <p className="whitespace-pre-wrap">{f.description}</p>
              {f.business_impact && <div><p className="text-[11.5px] font-medium text-ink">Business impact</p><p>{f.business_impact}</p></div>}
              {f.affected_endpoints?.length > 0 && (
                <div><p className="text-[11.5px] font-medium text-ink">Affected URLs ({f.affected_endpoints.length})</p>
                  <ul className="mt-1 space-y-0.5">{f.affected_endpoints.map((u) => <li key={u}><Mono className="break-all">{u}</Mono></li>)}</ul></div>)}
            </CardBody>
          </Card>
          <Card><CardHeader title="Evidence" subtitle="Encrypted at rest, hash-recorded, redacted of credentials and personal data. Viewing is audited." />
            <CardBody className="space-y-3">
              {d.data.evidence === undefined ? <Notice>Your role cannot view evidence.</Notice> :
                d.data.evidence.length === 0 ? <p className="text-[12px] text-ink-3">No evidence items.</p> :
                d.data.evidence.map((ev) => <EvidenceViewer key={ev.id} ev={ev} />)}
            </CardBody>
          </Card>
          <Card><CardHeader title="Reproduction" />
            <CardBody>
              <ol className="list-decimal space-y-1 pl-5 text-[12.5px] text-ink-2">{f.reproduction.map((s, i) => <li key={i}>{s}</li>)}</ol>
            </CardBody>
          </Card>
          <Card><CardHeader title="Remediation" />
            <CardBody className="space-y-3 text-[12.5px] text-ink-2">
              <p className="whitespace-pre-wrap">{f.remediation}</p>
              {d.data.remediation_tasks.map((r) => (
                <div key={r.id} className="rounded-md border border-line p-2">
                  <div className="flex items-center justify-between"><span className="text-ink">{r.title}</span><StatusBadge status={r.status} /></div>
                  {r.root_cause && <p className="mt-1 text-[11.5px] text-ink-3">Root cause: {r.root_cause}</p>}
                </div>))}
              <Link className="text-[11.5px] text-accent hover:underline" href="/remediation">Manage remediation tasks</Link>
            </CardBody>
          </Card>
        </div>
        <div className="space-y-4">
          <Card><CardHeader title="Classification" />
            <CardBody>
              <KV items={[
                ["CVSS", <span key="c">{f.cvss_score.toFixed(1)} <Mono className="block break-all">{f.cvss_vector}</Mono></span>],
                ["Risk score", f.risk_score.toFixed(1)], ["Confidence", f.confidence], ["Exposure class", exposureLabel(f.exposure_class)],
                ["CWE", f.cwe || "—"], ["Endpoint", <Mono key="e" className="break-all">{f.endpoint}</Mono>], ["Component", f.component || "—"],
                ["Testing identity", f.testing_identity || "—"], ["Expected", f.expected_permission || "—"], ["Observed", f.observed_permission || "—"],
                ["Tool", `${f.tool_name} ${f.tool_version}`], ["Retest", f.retest_result || "—"],
                ["Assessment", <Link key="a" className="text-accent" href={`/operations/${f.last_assessment_id}`}>view</Link>]]} />
              {f.references.length > 0 && <ul className="mt-3 space-y-0.5 text-[11.5px]">{f.references.map((r) => <li key={r} className="text-ink-3">{r}</li>)}</ul>}
            </CardBody>
          </Card>
          {can("finding:write") && (
            <Card><CardHeader title="Triage" />
              <CardBody className="space-y-2">
                <Field label="Status">
                  <Select value={status || f.status} onChange={(e) => setStatus(e.target.value)}>
                    {["open", "in_remediation", "accepted_risk", "false_positive"].map((s) => <option key={s} value={s}>{s.replace("_", " ")}</option>)}
                  </Select>
                </Field>
                <Field label="Comment"><Textarea value={comment} onChange={(e) => setComment(e.target.value)} /></Field>
                <p className="text-[11px] text-ink-3">Findings are marked fixed only by a retest, never manually.</p>
                <ErrorBox message={act.error} />
                <Button variant="primary" pending={act.pending} onClick={() => act.run(async () => {
                  await api(orgPath(orgId, `/findings/${f.id}`), { method: "PATCH", body: { status: status || f.status, comment } });
                  setComment(""); d.reload();
                })}>Save</Button>
              </CardBody>
            </Card>)}
          <Card><CardHeader title="History" />
            <CardBody>
              <ol className="space-y-1 text-[11.5px]">{[...f.history].reverse().map((h, i) => (
                <li key={i} className="border-b border-line/50 pb-1"><span className="text-ink-3">{fmtDate(h.at)}</span> <span className="text-ink-2">{h.event}</span>{h.comment && <span className="block text-ink-3">{h.comment}</span>}</li>))}
              </ol>
            </CardBody>
          </Card>
        </div>
      </div>
    </>
  );
}
