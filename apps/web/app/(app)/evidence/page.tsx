"use client";
import Link from "next/link";
import { useState } from "react";
import { EvidenceViewer } from "@/components/evidence";
import { Badge, Card, CardHeader, Empty, ErrorBox, Modal, Mono, PageHeader, Spinner, Table, Td, Th, Tr, fmtBytes, fmtDate } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Evidence } from "@/lib/types";

export default function EvidencePage() {
  const { orgId } = useSession();
  const ev = useApi<Evidence[]>(orgPath(orgId, "/evidence"));
  const [open, setOpen] = useState<Evidence | null>(null);
  return (
    <>
      <PageHeader title="Evidence Centre" subtitle="Minimal, redacted evidence stored with AES-256-GCM in object storage. Each item's SHA-256 is recorded at capture and re-checked on every read." />
      <Card>
        <CardHeader title={`${ev.data?.length ?? 0} evidence item(s)`} />
        {ev.loading ? <Spinner /> : ev.error ? <div className="p-4"><ErrorBox message={ev.error.message} /></div> : !ev.data?.length ? <div className="p-4"><Empty title="No evidence yet" /></div> : (
          <Table>
            <thead><tr><Th>Kind</Th><Th>Finding</Th><Th>Tool</Th><Th>SHA-256</Th><Th>Size</Th><Th>Captured</Th><Th /></tr></thead>
            <tbody>{ev.data.map((e) => (
              <Tr key={e.id}>
                <Td><Badge tone="blue">{e.kind.replaceAll("_", " ")}</Badge>{e.redacted && <Badge tone="green" className="ml-1">redacted</Badge>}</Td>
                <Td>{e.finding_id ? <Link className="hover:text-accent" href={`/findings/${e.finding_id}`}>view finding</Link> : "—"}</Td>
                <Td>{e.tool_name} <span className="text-ink-3">{e.tool_version}</span></Td>
                <Td><Mono>{e.sha256.slice(0, 20)}…</Mono></Td><Td className="tabular-nums">{fmtBytes(e.size_bytes)}</Td><Td>{fmtDate(e.created_at)}</Td>
                <Td className="text-right"><button className="text-[12px] text-accent hover:underline" onClick={() => setOpen(e)}>Inspect</button></Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
      {open && <Modal open wide onClose={() => setOpen(null)} title="Evidence"><EvidenceViewer ev={open} /></Modal>}
    </>
  );
}
