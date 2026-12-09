"use client";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, Empty, ErrorBox, Field, Input, Modal, Mono, Notice, PageHeader, Select, Spinner, StatusBadge, Table, Td, Textarea, Th, Tr, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Integration, Tool } from "@/lib/types";

const KINDS: Record<string, { label: string; secret?: string; help: string }> = {
  private_network: { label: "Private network access", help: "Allows scope policies to include these internal CIDRs. Owner approval required. Cloud metadata endpoints stay blocked." },
  postgres_audit: { label: "PostgreSQL configuration audit", secret: "DSN of a read-only audit role, e.g. postgresql://audit:…@db.example.com:5432/app", help: "Catalog-only, read-only session with a 5s statement timeout." },
  aws: { label: "AWS configuration audit", secret: '{"access_key_id":"…","secret_access_key":"…","region":"eu-west-1"} (SecurityAudit policy)', help: "Read-only API calls; boto3 must be installed in scanner workers." },
  test_account_provisioner: { label: "Test account provisioner", secret: "API key", help: "Optional endpoint that issues short-lived test accounts." },
};

export default function IntegrationsPage() {
  const { orgId, can } = useSession();
  const tools = useApi<Tool[]>("/api/v1/catalog/tools");
  const integ = useApi<Integration[]>(orgPath(orgId, "/integrations"));
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ kind: "private_network", name: "", cidrs: "", region: "", secret: "" });
  const [tool, setTool] = useState<Tool | null>(null);
  const act = useAction();
  const kind = KINDS[f.kind];

  return (
    <>
      <PageHeader title="Integrations" subtitle="Typed tool adapters with metadata, limits, parsers, normalizers, cancellation and health checks. External tools run only in isolated scanner workers." />
      <Card>
        <CardHeader title="Tool adapters" subtitle="Status reflects a live health check in this deployment. Unavailable tools are reported as not installed — never simulated." />
        {tools.loading ? <Spinner /> : (
          <Table>
            <thead><tr><Th>Adapter</Th><Th>Categories</Th><Th>Modes</Th><Th>Timeout</Th><Th>Status</Th><Th>Version / detail</Th><Th /></tr></thead>
            <tbody>{(tools.data ?? []).map((t) => (
              <Tr key={t.name}>
                <Td><p className="text-ink">{t.display_name}</p><Mono>{t.name}</Mono>{t.builtin && <Badge className="ml-1">built-in</Badge>}</Td>
                <Td className="text-[11.5px]">{t.categories.join(", ")}</Td><Td className="text-[11.5px]">{t.modes.join(", ")}</Td>
                <Td className="tabular-nums">{t.timeout_seconds}s</Td>
                <Td><StatusBadge status={t.health.available ? "ready" : t.health.status} /></Td>
                <Td className="max-w-xs text-[11.5px]">{t.health.version || t.health.detail}</Td>
                <Td className="text-right"><button className="text-[12px] text-accent hover:underline" onClick={() => setTool(t)}>Details</button></Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
      <Card className="mt-4">
        <CardHeader title="Organization integrations" subtitle="Credentials are stored in the vault and only fingerprints are shown."
          actions={can("integration:write") && <Button size="sm" variant="primary" onClick={() => setOpen(true)}>Add integration</Button>} />
        {!integ.data?.length ? <div className="p-4"><Empty title="No integrations configured" /></div> : (
          <Table>
            <thead><tr><Th>Name</Th><Th>Kind</Th><Th>Configuration</Th><Th>Credential</Th><Th>Status</Th><Th>Created</Th><Th /></tr></thead>
            <tbody>{integ.data.map((i) => (
              <Tr key={i.id}>
                <Td className="text-ink">{i.name}</Td><Td>{KINDS[i.kind]?.label ?? i.kind}</Td>
                <Td><Mono>{Object.entries(i.config).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(",") : String(v)}`).join("; ") || "—"}</Mono></Td>
                <Td>{i.has_credential ? <Badge tone="green">in vault</Badge> : "—"}</Td>
                <Td><StatusBadge status={i.status} /></Td><Td>{fmtDate(i.created_at)}</Td>
                <Td className="text-right">{i.status === "pending_approval" && can("org:manage") && <Button size="sm" variant="success" onClick={() => act.run(async () => {
                  await api(orgPath(orgId, `/integrations/${i.id}/approve`), { method: "POST" }); integ.reload();
                })}>Approve</Button>}</Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
        <ErrorBox message={act.error} />
      </Card>
      {tool && (
        <Modal open wide onClose={() => setTool(null)} title={tool.display_name}>
          <div className="space-y-3 text-[12.5px] text-ink-2">
            <p>{tool.documentation}</p>
            {!tool.health.available && <Notice tone="amber">Not available in this deployment. {tool.install_hint}</Notice>}
            <p className="text-[11.5px] text-ink-3">Limits: {Object.entries(tool.limits).map(([k, v]) => `${k} ${v}`).join(" · ")} · output {tool.output_format}</p>
          </div>
        </Modal>)}
      <Modal open={open} onClose={() => setOpen(false)} title="Add integration">
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); act.run(async () => {
          const config: Record<string, unknown> = {};
          if (f.kind === "private_network") config.cidrs = f.cidrs.split(/[\s,]+/).filter(Boolean);
          if (f.region) config.region = f.region;
          await api(orgPath(orgId, "/integrations"), { body: { kind: f.kind, name: f.name, config, secret: f.secret } });
          setF({ kind: "private_network", name: "", cidrs: "", region: "", secret: "" }); setOpen(false); integ.reload();
        }); }}>
          <Field label="Type"><Select value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
            {Object.entries(KINDS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</Select></Field>
          <p className="text-[11.5px] text-ink-3">{kind.help}</p>
          <Field label="Name"><Input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          {f.kind === "private_network" && <Field label="CIDRs"><Input required placeholder="10.20.0.0/16" value={f.cidrs} onChange={(e) => setF({ ...f, cidrs: e.target.value })} /></Field>}
          {f.kind === "aws" && <Field label="Region"><Input value={f.region} onChange={(e) => setF({ ...f, region: e.target.value })} /></Field>}
          {kind.secret && <Field label="Credential" hint={kind.secret}><Textarea className="mono" autoComplete="off" value={f.secret} onChange={(e) => setF({ ...f, secret: e.target.value })} /></Field>}
          <ErrorBox message={act.error} />
          <div className="flex justify-end gap-2"><Button type="button" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" pending={act.pending}>Save</Button></div>
        </form>
      </Modal>
    </>
  );
}
