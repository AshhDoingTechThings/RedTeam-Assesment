"use client";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, Empty, ErrorBox, Field, Input, KV, Modal, Mono, Notice, Select, StatusBadge, Table, Td, Th, Tr, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Asset, Integration, Verification } from "@/lib/types";

const TYPES = [
  ["web_application", "Web application", "https://app.example.com"],
  ["api", "API", "https://api.example.com"],
  ["repository", "Source repository", "acme/notes (mounted read-only in scanners)"],
  ["database", "Database (PostgreSQL)", "db.internal.example.com:5432"],
  ["cloud_account", "Cloud account (AWS)", "123456789012"],
] as const;

function VerifyDialog({ asset, onClose, onDone }: { asset: Asset; onClose: () => void; onDone: () => void }) {
  const { orgId } = useSession();
  const [method, setMethod] = useState(asset.asset_type === "web_application" || asset.asset_type === "api" ? "http_file" : "documented_authorization");
  const [docRef, setDocRef] = useState("");
  const [v, setV] = useState<Verification | null>(null);
  const act = useAction();
  const network = asset.asset_type === "web_application" || asset.asset_type === "api";

  const start = () => act.run(async () => {
    setV(await api<Verification>(orgPath(orgId, `/assets/${asset.id}/verifications`), { body: { method, document_reference: docRef } }));
  });
  const check = () => act.run(async () => {
    if (!v) return;
    const r = await api<Verification>(orgPath(orgId, `/verifications/${v.id}/check`), { method: "POST" });
    setV(r);
    if (r.status === "verified") onDone();
  });

  return (
    <Modal open onClose={onClose} title={`Verify ownership — ${asset.name}`}>
      {!v ? (
        <div className="space-y-3">
          <Notice>Testing is only possible after you prove control of the target. Nothing is sent to the target until verification succeeds, except the verification check itself.</Notice>
          <Field label="Method">
            <Select value={method} onChange={(e) => setMethod(e.target.value)}>
              {network && <option value="http_file">HTTP file at /.well-known/redteam-verification.txt</option>}
              {network && <option value="dns_txt">DNS TXT record (required for wildcard scope)</option>}
              <option value="documented_authorization">Documented authorization (repositories, databases, cloud accounts)</option>
            </Select>
          </Field>
          {method === "documented_authorization" && (
            <Field label="Authorization document reference" hint="Ticket, contract or change-request id proving you may test this asset.">
              <Input required value={docRef} onChange={(e) => setDocRef(e.target.value)} />
            </Field>
          )}
          <ErrorBox message={act.error} />
          <div className="flex justify-end"><Button variant="primary" onClick={start} pending={act.pending}>Continue</Button></div>
        </div>
      ) : (
        <div className="space-y-3">
          {v.method === "http_file" && <KV items={[["Serve this URL", <Mono key="u">{v.instructions.url}</Mono>], ["With content", <Mono key="c">{v.instructions.content}</Mono>]]} />}
          {v.method === "dns_txt" && <KV items={[["Record type", "TXT"], ["Name", <Mono key="n">{v.instructions.name}</Mono>], ["Value", <Mono key="v">{v.instructions.value}</Mono>]]} />}
          {v.method === "documented_authorization" && <p className="text-[12.5px] text-ink-2">Recorded against document <Mono>{v.document_reference}</Mono>.</p>}
          <KV items={[["Status", <StatusBadge key="s" status={v.status} />], ["Attempts", v.attempts]]} />
          {v.failure_reason && <ErrorBox message={v.failure_reason} />}
          <ErrorBox message={act.error} />
          <div className="flex justify-end gap-2">
            <Button onClick={onClose}>Close</Button>
            {v.status !== "verified" && <Button variant="primary" onClick={check} pending={act.pending}>Check now</Button>}
          </div>
        </div>
      )}
    </Modal>
  );
}

export function AssetsTab({ projectId }: { projectId: string }) {
  const { orgId, can } = useSession();
  const assets = useApi<Asset[]>(orgPath(orgId, "/assets"));
  const integrations = useApi<Integration[]>(orgPath(orgId, "/integrations"));
  const [adding, setAdding] = useState(false);
  const [verifying, setVerifying] = useState<Asset | null>(null);
  const [f, setF] = useState({ asset_type: "web_application", name: "", identifier: "", criticality: "medium", integration_id: "", protected_url: "", logout_url: "" });
  const act = useAction();
  const list = (assets.data ?? []).filter((a) => a.project_id === projectId);
  const approved = (integrations.data ?? []).filter((i) => i.status === "approved");

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    act.run(async () => {
      const attributes: Record<string, string> = {};
      if (f.protected_url) attributes.protected_url = f.protected_url;
      if (f.logout_url) attributes.logout_url = f.logout_url;
      await api(orgPath(orgId, `/projects/${projectId}/assets`), { body: {
        asset_type: f.asset_type, name: f.name, identifier: f.identifier, criticality: f.criticality,
        integration_id: f.integration_id || null, attributes } });
      setAdding(false); assets.reload();
    });
  };

  return (
    <Card>
      <CardHeader title="Assets" subtitle="Targets in this project. Each must be ownership-verified before it can enter a scope policy."
        actions={can("asset:write") && <Button variant="primary" size="sm" onClick={() => setAdding(true)}>Register asset</Button>} />
      {!list.length ? <div className="p-4"><Empty title="No assets registered" /></div> : (
        <Table>
          <thead><tr><Th>Asset</Th><Th>Type</Th><Th>Criticality</Th><Th>Ownership</Th><Th>Verified</Th><Th /></tr></thead>
          <tbody>{list.map((a) => (
            <Tr key={a.id}>
              <Td><p className="font-medium text-ink">{a.name}</p><Mono>{a.identifier}</Mono>
                {a.integration_id && <Badge tone="violet" className="ml-2">private network</Badge>}</Td>
              <Td>{a.asset_type.replace("_", " ")}</Td>
              <Td className="capitalize">{a.criticality}</Td>
              <Td><StatusBadge status={a.verification_status} /></Td>
              <Td>{fmtDate(a.verified_at)}</Td>
              <Td className="text-right">{a.verification_status !== "verified" && can("verification:write") &&
                <Button size="sm" onClick={() => setVerifying(a)}>Verify ownership</Button>}</Td>
            </Tr>))}
          </tbody>
        </Table>
      )}
      {verifying && <VerifyDialog asset={verifying} onClose={() => setVerifying(null)} onDone={() => assets.reload()} />}
      <Modal open={adding} onClose={() => setAdding(false)} title="Register asset">
        <form className="space-y-3" onSubmit={submit}>
          <Field label="Type">
            <Select value={f.asset_type} onChange={(e) => setF({ ...f, asset_type: e.target.value })}>
              {TYPES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </Select>
          </Field>
          <Field label="Name"><Input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label="Identifier" hint="Exactly what will be tested. Subdomains and other hosts are never added automatically.">
            <Input required placeholder={TYPES.find((t) => t[0] === f.asset_type)?.[2]} value={f.identifier} onChange={(e) => setF({ ...f, identifier: e.target.value })} />
          </Field>
          <Field label="Business criticality">
            <Select value={f.criticality} onChange={(e) => setF({ ...f, criticality: e.target.value })}>
              {["low", "medium", "high", "critical"].map((c) => <option key={c}>{c}</option>)}
            </Select>
          </Field>
          <Field label="Integration" hint="Private/internal targets require an owner-approved private-network integration. Databases and cloud accounts use their audit integration.">
            <Select value={f.integration_id} onChange={(e) => setF({ ...f, integration_id: e.target.value })}>
              <option value="">None (public internet target)</option>
              {approved.map((i) => <option key={i.id} value={i.id}>{i.name} ({i.kind.replaceAll("_", " ")})</option>)}
            </Select>
          </Field>
          {(f.asset_type === "web_application" || f.asset_type === "api") && (
            <div className="grid grid-cols-2 gap-3">
              <Field label="Protected URL (optional)" hint="Page that requires login; used for session checks."><Input value={f.protected_url} onChange={(e) => setF({ ...f, protected_url: e.target.value })} /></Field>
              <Field label="Logout URL (optional)" hint="Used only by the approval-gated session invalidation test."><Input value={f.logout_url} onChange={(e) => setF({ ...f, logout_url: e.target.value })} /></Field>
            </div>
          )}
          <ErrorBox message={act.error} />
          <div className="flex justify-end gap-2"><Button type="button" onClick={() => setAdding(false)}>Cancel</Button><Button variant="primary" pending={act.pending}>Register</Button></div>
        </form>
      </Modal>
    </Card>
  );
}
