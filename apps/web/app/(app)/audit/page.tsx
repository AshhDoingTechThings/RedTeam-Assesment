"use client";
import { ShieldCheck, ShieldX } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, ErrorBox, Input, Mono, PageHeader, Spinner, Table, Td, Th, Tr, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { AuditEntry } from "@/lib/types";

export default function AuditPage() {
  const { orgId } = useSession();
  const [action, setAction] = useState("");
  const logs = useApi<AuditEntry[]>(orgPath(orgId, `/audit-logs${action ? `?action=${encodeURIComponent(action)}` : ""}`));
  const [chain, setChain] = useState<{ valid: boolean; entries: number; first_invalid_seq?: number } | null>(null);
  const act = useAction();
  return (
    <>
      <PageHeader title="Audit Logs" subtitle="Append-only, hash-chained record of every security-relevant action by users and agents. Secrets are redacted before they are written."
        actions={<>
          {chain && (chain.valid ? <Badge tone="green"><ShieldCheck className="h-3 w-3" />chain intact · {chain.entries} entries</Badge>
            : <Badge tone="red"><ShieldX className="h-3 w-3" />chain broken at #{chain.first_invalid_seq}</Badge>)}
          <Button pending={act.pending} onClick={() => act.run(async () => setChain(await api(orgPath(orgId, "/audit-logs/verify"))))}>Verify hash chain</Button>
        </>} />
      <ErrorBox message={act.error} />
      <Card>
        <CardHeader title="Events" actions={<Input className="w-64" placeholder="Filter by action prefix, e.g. assessment." value={action} onChange={(e) => setAction(e.target.value)} />} />
        {logs.loading ? <Spinner /> : (
          <Table>
            <thead><tr><Th>#</Th><Th>Time</Th><Th>Actor</Th><Th>Action</Th><Th>Resource</Th><Th>Details</Th><Th>Hash</Th></tr></thead>
            <tbody>{(logs.data ?? []).map((l) => (
              <Tr key={l.id}>
                <Td className="tabular-nums">{l.seq}</Td><Td className="whitespace-nowrap">{fmtDate(l.at)}</Td>
                <Td><Badge tone={l.actor_type === "agent" ? "violet" : "neutral"}>{l.actor_type}</Badge> <Mono>{String(l.actor ?? "").slice(0, 12)}</Mono></Td>
                <Td className="text-ink">{l.action}</Td>
                <Td><span className="text-ink-3">{l.resource_type}</span> <Mono>{String(l.resource_id ?? "").slice(0, 8)}</Mono></Td>
                <Td className="max-w-sm truncate text-[11px] text-ink-3" title={JSON.stringify(l.details)}>{JSON.stringify(l.details)}</Td>
                <Td><Mono>{l.hash.slice(0, 10)}</Mono></Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
