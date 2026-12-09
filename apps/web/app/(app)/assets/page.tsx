"use client";
import Link from "next/link";
import { useMemo, useState } from "react";
import { Badge, Card, CardHeader, Empty, Input, Mono, PageHeader, Select, Spinner, StatusBadge, Table, Td, Th, Tr, fmtDate } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Asset, Project } from "@/lib/types";

export default function AssetsPage() {
  const { orgId } = useSession();
  const assets = useApi<Asset[]>(orgPath(orgId, "/assets"));
  const projects = useApi<Project[]>(orgPath(orgId, "/projects"));
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const shown = useMemo(() => (assets.data ?? []).filter((a) => (!type || a.asset_type === type)
    && (!q || `${a.name} ${a.identifier}`.toLowerCase().includes(q.toLowerCase()))), [assets.data, q, type]);
  const pname = (id: string) => projects.data?.find((p) => p.id === id)?.name ?? "—";
  return (
    <>
      <PageHeader title="Assets" subtitle="Every registered target across projects. Register and verify assets from their project workspace." />
      <Card>
        <CardHeader title={`${shown.length} asset(s)`} actions={<>
          <Input className="w-56" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} />
          <Select className="w-44" value={type} onChange={(e) => setType(e.target.value)}>
            <option value="">All types</option>{["web_application", "api", "repository", "database", "cloud_account"].map((t) => <option key={t} value={t}>{t.replace("_", " ")}</option>)}
          </Select></>} />
        {assets.loading ? <Spinner /> : !shown.length ? <div className="p-4"><Empty title="No assets" /></div> : (
          <Table>
            <thead><tr><Th>Asset</Th><Th>Project</Th><Th>Type</Th><Th>Criticality</Th><Th>Ownership</Th><Th>Verified at</Th></tr></thead>
            <tbody>{shown.map((a) => (
              <Tr key={a.id}>
                <Td><p className="text-ink">{a.name}</p><Mono>{a.identifier}</Mono>{a.integration_id && <Badge tone="violet" className="ml-2">private</Badge>}</Td>
                <Td><Link className="hover:text-accent" href={`/projects/${a.project_id}`}>{pname(a.project_id)}</Link></Td>
                <Td>{a.asset_type.replace("_", " ")}</Td><Td className="capitalize">{a.criticality}</Td>
                <Td><StatusBadge status={a.verification_status} /></Td><Td>{fmtDate(a.verified_at)}</Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
