"use client";
import { useMemo, useState } from "react";
import { Badge, Card, CardHeader, Empty, Input, Mono, PageHeader, Select, Spinner, Table, Td, Th, Tr, fmtAgo } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Asset, SurfaceItem } from "@/lib/types";

export default function AttackSurfacePage() {
  const { orgId } = useSession();
  const items = useApi<SurfaceItem[]>(orgPath(orgId, "/attack-surface"));
  const assets = useApi<Asset[]>(orgPath(orgId, "/assets"));
  const [kind, setKind] = useState("");
  const [q, setQ] = useState("");
  const kinds = useMemo(() => [...new Set((items.data ?? []).map((i) => i.kind))].sort(), [items.data]);
  const shown = (items.data ?? []).filter((i) => (!kind || i.kind === kind) && (!q || i.location.toLowerCase().includes(q.toLowerCase())));
  const aname = (id: string) => assets.data?.find((a) => a.id === id)?.name ?? "—";
  const counts = kinds.map((k) => [k, (items.data ?? []).filter((i) => i.kind === k).length] as const);
  return (
    <>
      <PageHeader title="Attack Surface" subtitle="Routes, API operations, forms, technologies and out-of-scope references discovered inside authorized scope. Out-of-scope references are recorded, never requested." />
      <div className="mb-3 flex flex-wrap gap-2">{counts.map(([k, n]) => <Badge key={k} tone="blue">{k.replaceAll("_", " ")}: {n}</Badge>)}</div>
      <Card>
        <CardHeader title={`${shown.length} item(s)`} actions={<>
          <Input className="w-64" placeholder="Filter location" value={q} onChange={(e) => setQ(e.target.value)} />
          <Select className="w-44" value={kind} onChange={(e) => setKind(e.target.value)}><option value="">All kinds</option>{kinds.map((k) => <option key={k}>{k}</option>)}</Select></>} />
        {items.loading ? <Spinner /> : !shown.length ? <div className="p-4"><Empty title="No attack surface recorded">Run an assessment with reconnaissance enabled.</Empty></div> : (
          <Table>
            <thead><tr><Th>Kind</Th><Th>Method</Th><Th>Location</Th><Th>Asset</Th><Th>Details</Th><Th>Last seen</Th></tr></thead>
            <tbody>{shown.slice(0, 1000).map((i) => (
              <Tr key={i.id}>
                <Td><Badge>{i.kind.replaceAll("_", " ")}</Badge></Td><Td><Mono>{i.method}</Mono></Td>
                <Td><Mono className="break-all">{i.location}</Mono></Td><Td>{aname(i.asset_id)}</Td>
                <Td className="max-w-xs truncate text-[11px] text-ink-3">{JSON.stringify(i.details)}</Td><Td>{fmtAgo(i.last_seen)}</Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
