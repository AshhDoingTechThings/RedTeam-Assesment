"use client";
import { ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, Checkbox, Empty, ErrorBox, Field, Input, KV, Modal, Mono, Notice, Select, StatusBadge, Table, Td, Textarea, Th, Tr, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Asset, AuthorizationRec, Category, Integration, Project, ScopePolicy } from "@/lib/types";

const list = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
export const MODE_TONE = { passive: "green", safe_active: "blue", intrusive: "red" } as const;

function PolicyForm({ project, onDone, onCancel }: { project: Project; onDone: () => void; onCancel: () => void }) {
  const { orgId } = useSession();
  const assets = useApi<Asset[]>(orgPath(orgId, "/assets"));
  const cats = useApi<Category[]>("/api/v1/catalog/categories");
  const integrations = useApi<Integration[]>(orgPath(orgId, "/integrations"));
  const verified = (assets.data ?? []).filter((a) => a.project_id === project.id && a.verification_status === "verified");
  const [sel, setSel] = useState<string[]>([]);
  const [catSel, setCatSel] = useState<string[]>([]);
  const [f, setF] = useState({ name: "", hosts: "", ports: "", prefixes: "/", excluded: "", rps: "2", concurrency: "2", total: "2000", valid_days: "7", private: false, cidrs: "" });
  const act = useAction();

  const toggleAsset = (a: Asset) => {
    const next = sel.includes(a.id) ? sel.filter((x) => x !== a.id) : [...sel, a.id];
    setSel(next);
    if (!f.hosts) { // convenience: prefill the hosts of selected web assets (still editable, never expanded)
      try { setF({ ...f, hosts: new URL(a.identifier).hostname }); } catch { /* not a URL */ }
    }
  };
  const privateCidrs = (integrations.data ?? []).filter((i) => i.kind === "private_network" && i.status === "approved")
    .flatMap((i) => (i.config.cidrs as string[] | undefined) ?? []);

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    act.run(async () => {
      await api(orgPath(orgId, `/projects/${project.id}/scope-policies`), { body: {
        name: f.name, environment: project.environment, asset_ids: sel, allowed_hosts: list(f.hosts),
        allowed_ports: list(f.ports).map(Number), allowed_path_prefixes: list(f.prefixes), excluded_paths: list(f.excluded),
        allowed_categories: catSel, max_requests_per_second: Number(f.rps), max_concurrency: Number(f.concurrency),
        max_requests_total: Number(f.total), allow_private_network: f.private, private_cidrs: f.private ? list(f.cidrs) : [],
        valid_days: Number(f.valid_days) } });
      onDone();
    });
  };

  return (
    <form className="space-y-3" onSubmit={submit}>
      <Field label="Policy name"><Input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
      <Field label="Assets (ownership-verified only)">
        <div className="space-y-1 pt-1">
          {!verified.length && <p className="text-[12px] text-ink-3">No verified assets in this project.</p>}
          {verified.map((a) => <Checkbox key={a.id} checked={sel.includes(a.id)} onChange={() => toggleAsset(a)} label={<>{a.name} <Mono>{a.identifier}</Mono></>} />)}
        </div>
      </Field>
      <div className="grid grid-cols-2 gap-3">
        <Field label="Allowed hosts" hint="Exact hosts; *.example.com requires DNS verification. Nothing else is ever contacted."><Input required value={f.hosts} onChange={(e) => setF({ ...f, hosts: e.target.value })} /></Field>
        <Field label="Allowed ports" hint="Empty = scheme default only"><Input value={f.ports} onChange={(e) => setF({ ...f, ports: e.target.value })} /></Field>
        <Field label="Allowed path prefixes"><Input value={f.prefixes} onChange={(e) => setF({ ...f, prefixes: e.target.value })} /></Field>
        <Field label="Excluded paths"><Input placeholder="/admin/delete, /billing" value={f.excluded} onChange={(e) => setF({ ...f, excluded: e.target.value })} /></Field>
        <Field label="Max requests / second"><Input type="number" min="0.1" max="50" step="0.1" value={f.rps} onChange={(e) => setF({ ...f, rps: e.target.value })} /></Field>
        <Field label="Max concurrency"><Input type="number" min="1" max="16" value={f.concurrency} onChange={(e) => setF({ ...f, concurrency: e.target.value })} /></Field>
        <Field label="Total request budget"><Input type="number" min="10" max="200000" value={f.total} onChange={(e) => setF({ ...f, total: e.target.value })} /></Field>
        <Field label="Authorization validity (days)"><Input type="number" min="1" max="30" value={f.valid_days} onChange={(e) => setF({ ...f, valid_days: e.target.value })} /></Field>
      </div>
      <Field label="Permitted test categories">
        <div className="grid grid-cols-2 gap-1.5 pt-1">
          {(cats.data ?? []).map((c) => (
            <Checkbox key={c.key} checked={catSel.includes(c.key)} onChange={(v) => setCatSel(v ? [...catSel, c.key] : catSel.filter((x) => x !== c.key))}
              label={<span className="flex items-center gap-1.5">{c.label}<Badge tone={MODE_TONE[c.mode]}>{c.mode.replace("_", " ")}</Badge></span>} />
          ))}
        </div>
      </Field>
      <Checkbox checked={f.private} onChange={(v) => setF({ ...f, private: v })} label="Allow private network targets"
        description={privateCidrs.length ? `Only within approved private-network integrations: ${privateCidrs.join(", ")}` : "Requires an approved private-network integration (Integrations page)."} />
      {f.private && <Field label="Private CIDRs" hint="Must be covered by an approved integration. Cloud metadata addresses are always blocked."><Input value={f.cidrs} onChange={(e) => setF({ ...f, cidrs: e.target.value })} placeholder={privateCidrs.join(", ")} /></Field>}
      <ErrorBox message={act.error} />
      <div className="flex justify-end gap-2"><Button type="button" onClick={onCancel}>Cancel</Button><Button variant="primary" pending={act.pending}>Create scope policy</Button></div>
    </form>
  );
}
