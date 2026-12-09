"use client";
import { useState } from "react";
import { Button, Card, CardHeader, Empty, ErrorBox, Field, Input, Modal, Mono, Notice, Select, StatusBadge, Table, Td, Textarea, Th, Tr, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Asset, Canary, Identity } from "@/lib/types";

export function CanariesTab({ projectId }: { projectId: string }) {
  const { orgId, can } = useSession();
  const canaries = useApi<Canary[]>(orgPath(orgId, `/projects/${projectId}/canaries`));
  const ids = useApi<Identity[]>(orgPath(orgId, `/projects/${projectId}/identities`));
  const assets = useApi<Asset[]>(orgPath(orgId, "/assets"));
  const [open, setOpen] = useState(false);
  const blank = { kind: "object", asset_id: "", name: "", owner_identity_id: "", marker: "", resource_url: "", create_url: "",
    create_body: '{"text": "{marker}"}', id_json_path: "id", read_url_template: "", cleanup_url_template: "" };
  const [f, setF] = useState(blank);
  const [deny, setDeny] = useState<Record<string, boolean>>({});
  const act = useAction();
  const idName = (id: string) => ids.data?.find((i) => i.id === id)?.name ?? id.slice(0, 8);
  const projectAssets = (assets.data ?? []).filter((a) => a.project_id === projectId && a.verification_status === "verified");

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    act.run(async () => {
      const expected_access = Object.fromEntries(Object.entries(deny).filter(([, v]) => v).map(([k]) => [k, "deny"]));
      const body: Record<string, unknown> = { asset_id: f.asset_id, name: f.name, kind: f.kind, owner_identity_id: f.owner_identity_id, expected_access };
      if (f.kind === "object") {
        Object.assign(body, { create_request: { method: "POST", url: f.create_url, body: f.create_body, id_json_path: f.id_json_path },
          read_url_template: f.read_url_template, cleanup_url_template: f.cleanup_url_template });
      } else {
        Object.assign(body, { resource_url: f.resource_url, marker: f.marker || null });
      }
      await api(orgPath(orgId, `/projects/${projectId}/canaries`), { body });
      setOpen(false); setF(blank); setDeny({}); canaries.reload();
    });
  };

  return (
    <Card>
      <CardHeader title="Canary resources" subtitle="Synthetic records and privileged functions used to prove access-control failures without touching real customer data. Object canaries are created and cleaned up by the platform."
        actions={can("canary:write") && <Button size="sm" variant="primary" onClick={() => setOpen(true)}>Add canary</Button>} />
      {!canaries.data?.length ? <div className="p-4"><Empty title="No canaries">Without canaries, authorization and data-exposure checks are reported as untested — never as passed.</Empty></div> : (
        <Table>
          <thead><tr><Th>Name</Th><Th>Kind</Th><Th>Owner</Th><Th>Must be denied to</Th><Th>Marker</Th><Th>Status</Th><Th>Cleaned up</Th></tr></thead>
          <tbody>{canaries.data.map((c) => (
            <Tr key={c.id}>
              <Td className="font-medium text-ink">{c.name}</Td><Td>{c.kind}</Td><Td>{idName(c.owner_identity_id)}</Td>
              <Td>{Object.keys(c.expected_access).map(idName).join(", ") || "—"}</Td>
              <Td><Mono>{c.marker}</Mono></Td><Td><StatusBadge status={c.status} /></Td><Td>{fmtDate(c.cleaned_up_at)}</Td>
            </Tr>))}
          </tbody>
        </Table>
      )}
      <Modal open={open} onClose={() => setOpen(false)} title="Add canary resource" wide>
        <form className="space-y-3" onSubmit={submit}>
          <Notice>Canary URLs must be inside the asset; internal, metadata and out-of-scope URLs are rejected when tasks are planned.</Notice>
          <div className="grid grid-cols-3 gap-3">
            <Field label="Kind">
              <Select value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
                <option value="object">Synthetic object (BOLA / data exposure)</option><option value="function">Privileged function (BFLA)</option>
              </Select>
            </Field>
            <Field label="Asset">
              <Select required value={f.asset_id} onChange={(e) => setF({ ...f, asset_id: e.target.value })}>
                <option value="">Select a verified asset</option>
                {projectAssets.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </Select>
            </Field>
            <Field label="Name"><Input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
            <Field label="Owner identity" hint="The identity that legitimately owns it.">
              <Select required value={f.owner_identity_id} onChange={(e) => setF({ ...f, owner_identity_id: e.target.value })}>
                <option value="">Select</option>{(ids.data ?? []).map((i) => <option key={i.id} value={i.id}>{i.name} ({i.role_label})</option>)}
              </Select>
            </Field>
          </div>
          {f.kind === "object" ? (
            <div className="grid grid-cols-2 gap-3">
              <Field label="Create URL (POST, as owner)"><Input required value={f.create_url} onChange={(e) => setF({ ...f, create_url: e.target.value })} /></Field>
              <Field label="ID JSON path in response"><Input required value={f.id_json_path} onChange={(e) => setF({ ...f, id_json_path: e.target.value })} /></Field>
              <Field label="Request body" hint="{marker} is replaced by a unique synthetic marker." className="col-span-2">
                <Textarea className="mono" value={f.create_body} onChange={(e) => setF({ ...f, create_body: e.target.value })} />
              </Field>
              <Field label="Read URL template" hint="Use {id}, e.g. https://app/api/notes/{id}"><Input required value={f.read_url_template} onChange={(e) => setF({ ...f, read_url_template: e.target.value })} /></Field>
              <Field label="Cleanup URL template (DELETE)"><Input value={f.cleanup_url_template} onChange={(e) => setF({ ...f, cleanup_url_template: e.target.value })} /></Field>
            </div>
          ) : (
            <div className="grid grid-cols-2 gap-3">
              <Field label="Function URL"><Input required value={f.resource_url} onChange={(e) => setF({ ...f, resource_url: e.target.value })} /></Field>
              <Field label="Marker in authorized response" hint="Text that proves the function executed (optional)."><Input value={f.marker} onChange={(e) => setF({ ...f, marker: e.target.value })} /></Field>
            </div>
          )}
          <Field label="Identities that must be denied">
            <div className="flex flex-wrap gap-3 pt-1">
              {(ids.data ?? []).filter((i) => i.id !== f.owner_identity_id).map((i) => (
                <label key={i.id} className="flex items-center gap-1.5 text-[12.5px]">
                  <input type="checkbox" className="accent-accent" checked={!!deny[i.id]} onChange={(e) => setDeny({ ...deny, [i.id]: e.target.checked })} /> {i.name}
                </label>))}
            </div>
          </Field>
          <ErrorBox message={act.error} />
          <div className="flex justify-end gap-2"><Button type="button" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" pending={act.pending}>Create canary</Button></div>
        </form>
      </Modal>
    </Card>
  );
}
