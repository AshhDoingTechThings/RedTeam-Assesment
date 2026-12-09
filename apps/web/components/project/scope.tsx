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

function AuthorizeForm({ project, policy, onDone, onCancel }: { project: Project; policy: ScopePolicy; onDone: () => void; onCancel: () => void }) {
  const { orgId, me } = useSession();
  const [statement, setStatement] = useState("");
  const [confirm, setConfirm] = useState(false);
  const act = useAction();
  return (
    <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); act.run(async () => {
      await api(orgPath(orgId, `/projects/${project.id}/authorizations`), { body: { scope_policy_id: policy.id, statement, confirm: true } });
      onDone();
    }); }}>
      <Notice tone="amber">This creates an immutable, signed authorization record. Testing is limited to exactly this scope for {policy.valid_days} day(s); it cannot be expanded by users or AI agents.</Notice>
      <KV items={[["Hosts", policy.allowed_hosts.join(", ")], ["Categories", policy.allowed_categories.join(", ")],
        ["Rate", `${policy.max_requests_per_second} req/s, ${policy.max_concurrency} concurrent, ${policy.max_requests_total} total`],
        ["Responsible", me.user.full_name || me.user.email]]} />
      <Field label="Authorization statement" hint="At least 40 characters, e.g. who owns the system and why testing is authorized.">
        <Textarea required minLength={40} rows={4} value={statement} onChange={(e) => setStatement(e.target.value)} />
      </Field>
      <Checkbox checked={confirm} onChange={setConfirm} label="I confirm I own these assets or am authorized by their owner to test them within this scope." />
      <ErrorBox message={act.error} />
      <div className="flex justify-end gap-2"><Button type="button" onClick={onCancel}>Cancel</Button><Button variant="primary" disabled={!confirm} pending={act.pending}>Sign authorization</Button></div>
    </form>
  );
}

export function ScopeTab({ project }: { project: Project }) {
  const { orgId, can } = useSession();
  const policies = useApi<ScopePolicy[]>(orgPath(orgId, `/projects/${project.id}/scope-policies`));
  const auths = useApi<AuthorizationRec[]>(orgPath(orgId, "/authorizations"));
  const [creating, setCreating] = useState(false);
  const [authorizing, setAuthorizing] = useState<ScopePolicy | null>(null);
  const [verify, setVerify] = useState<Record<string, { signature_valid: boolean; revoked: boolean; expired: boolean }>>({});
  const act = useAction();
  const projectAuths = (auths.data ?? []).filter((a) => a.project_id === project.id);
  const now = Date.now();

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title="Scope policies" subtitle="Hosts, ports, paths, categories and rate limits. A policy becomes usable only once signed as an authorization."
          actions={can("scope:write") && <Button size="sm" variant="primary" onClick={() => setCreating(true)}>New scope policy</Button>} />
        {!policies.data?.length ? <div className="p-4"><Empty title="No scope policies" /></div> : (
          <Table>
            <thead><tr><Th>Policy</Th><Th>Hosts</Th><Th>Categories</Th><Th>Limits</Th><Th>Private</Th><Th /></tr></thead>
            <tbody>{policies.data.map((p) => (
              <Tr key={p.id}>
                <Td className="font-medium text-ink">{p.name}</Td>
                <Td><Mono>{p.allowed_hosts.join(", ")}{p.allowed_ports.length ? ` :${p.allowed_ports.join(",")}` : ""}</Mono></Td>
                <Td>{p.allowed_categories.length} categories</Td>
                <Td className="tabular-nums">{p.max_requests_per_second}/s · {p.max_requests_total}</Td>
                <Td>{p.allow_private_network ? <Mono>{p.private_cidrs.join(", ")}</Mono> : "No"}</Td>
                <Td className="text-right">{can("authorization:create") && <Button size="sm" onClick={() => setAuthorizing(p)}>Sign authorization</Button>}</Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
      <Card>
        <CardHeader title="Authorizations" subtitle="Immutable signed records. Every scanner job re-verifies the signature, validity window and revocation before sending a single request." />
        {!projectAuths.length ? <div className="p-4"><Empty title="No authorizations signed" /></div> : (
          <Table>
            <thead><tr><Th>Record</Th><Th>Valid</Th><Th>Status</Th><Th>Integrity</Th><Th /></tr></thead>
            <tbody>{projectAuths.map((a) => {
              const state = a.revoked_at ? "revoked" : new Date(a.expires_at).getTime() < now ? "expired" : "active";
              const v = verify[a.id];
              return (
                <Tr key={a.id}>
                  <Td><Mono>{a.record_hash.slice(0, 16)}…</Mono><p className="max-w-md truncate text-[11.5px] text-ink-3">{a.statement}</p></Td>
                  <Td>{fmtDate(a.valid_from)} → {fmtDate(a.expires_at)}</Td>
                  <Td><StatusBadge status={state} /></Td>
                  <Td>{v ? (v.signature_valid ? <Badge tone="green"><ShieldCheck className="h-3 w-3" />signature valid</Badge> : <Badge tone="red">SIGNATURE INVALID</Badge>) :
                    <Button size="sm" variant="ghost" onClick={async () => {
                      const r = await api<{ signature_valid: boolean; revoked: boolean; expired: boolean }>(orgPath(orgId, `/authorizations/${a.id}/verify`));
                      setVerify({ ...verify, [a.id]: r });
                    }}>Verify signature</Button>}</Td>
                  <Td className="text-right">{state === "active" && can("authorization:revoke") &&
                    <Button size="sm" variant="danger" pending={act.pending} onClick={() => {
                      if (window.confirm("Revoke this authorization? Running assessments using it will stop.")) {
                        act.run(async () => { await api(orgPath(orgId, `/authorizations/${a.id}/revoke`), { method: "POST" }); auths.reload(); });
                      }
                    }}>Revoke</Button>}</Td>
                </Tr>);
            })}</tbody>
          </Table>
        )}
        <ErrorBox message={act.error} />
      </Card>
      <Modal open={creating} onClose={() => setCreating(false)} title="New scope policy" wide>
        <PolicyForm project={project} onCancel={() => setCreating(false)} onDone={() => { setCreating(false); policies.reload(); }} />
      </Modal>
      {authorizing && (
        <Modal open onClose={() => setAuthorizing(null)} title={`Sign authorization — ${authorizing.name}`} wide>
          <AuthorizeForm project={project} policy={authorizing} onCancel={() => setAuthorizing(null)} onDone={() => { setAuthorizing(null); auths.reload(); }} />
        </Modal>
      )}
    </div>
  );
}
