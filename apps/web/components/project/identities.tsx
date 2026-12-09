"use client";
import { useState } from "react";
import { Button, Card, CardHeader, Empty, ErrorBox, Field, Input, Modal, Mono, Notice, Select, StatusBadge, Table, Td, Th, Tr, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Identity } from "@/lib/types";

export function IdentitiesTab({ projectId }: { projectId: string }) {
  const { orgId, can } = useSession();
  const ids = useApi<Identity[]>(orgPath(orgId, `/projects/${projectId}/identities`));
  const [open, setOpen] = useState(false);
  const blank = { name: "", role_label: "user", auth_type: "bearer", header_name: "", secret: "", expires_at: "" };
  const [f, setF] = useState(blank);
  const act = useAction();

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    act.run(async () => {
      await api(orgPath(orgId, `/projects/${projectId}/identities`), { body: {
        ...f, expires_at: f.expires_at ? new Date(f.expires_at).toISOString() : null } });
      setF(blank); setOpen(false); ids.reload();
    });
  };
  const remove = (id: string) => act.run(async () => {
    await api(orgPath(orgId, `/identities/${id}`), { method: "DELETE" }); ids.reload();
  });

  return (
    <Card>
      <CardHeader title="Test identities" subtitle="Dedicated test accounts used for authentication and authorization testing. Secrets are encrypted in the vault, sealed for scanner workers only, and never shown to AI agents or returned by the API."
        actions={can("identity:write") && <Button size="sm" variant="primary" onClick={() => setOpen(true)}>Add identity</Button>} />
      {!ids.data?.length ? <div className="p-4"><Empty title="No test identities">Add at least two (e.g. two users and an admin) to test access control.</Empty></div> : (
        <Table>
          <thead><tr><Th>Name</Th><Th>Role</Th><Th>Auth</Th><Th>Credential fingerprint</Th><Th>Expires</Th><Th>Status</Th><Th /></tr></thead>
          <tbody>{ids.data.map((i) => (
            <Tr key={i.id}>
              <Td className="font-medium text-ink">{i.name}</Td><Td>{i.role_label}</Td>
              <Td>{i.auth_type}{i.header_name && <Mono className="ml-1">{i.header_name}</Mono>}</Td>
              <Td><Mono>{i.credential_fingerprint || "—"}</Mono></Td>
              <Td>{fmtDate(i.expires_at)}</Td>
              <Td><StatusBadge status={i.active ? "active" : "revoked"} /></Td>
              <Td className="text-right">{can("identity:write") && i.active && <Button size="sm" variant="ghost" onClick={() => remove(i.id)}>Revoke</Button>}</Td>
            </Tr>))}
          </tbody>
        </Table>
      )}
      <ErrorBox message={act.error} />
      <Modal open={open} onClose={() => setOpen(false)} title="Add test identity">
        <form className="space-y-3" onSubmit={submit}>
          <Notice tone="amber">Use dedicated test accounts only. Never enter production user credentials or credentials for systems you are not authorized to test.</Notice>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Name"><Input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
            <Field label="Role">
              <Select value={f.role_label} onChange={(e) => setF({ ...f, role_label: e.target.value })}>
                {["anonymous", "user", "staff", "admin"].map((r) => <option key={r}>{r}</option>)}
              </Select>
            </Field>
            <Field label="Authentication">
              <Select value={f.auth_type} onChange={(e) => setF({ ...f, auth_type: e.target.value })}>
                <option value="bearer">Bearer token</option><option value="cookie">Session cookie</option>
                <option value="header">Custom header</option><option value="basic">Basic (user:password)</option><option value="none">None (anonymous)</option>
              </Select>
            </Field>
            {f.auth_type === "header" && <Field label="Header name"><Input required pattern="[A-Za-z0-9-]+" value={f.header_name} onChange={(e) => setF({ ...f, header_name: e.target.value })} /></Field>}
          </div>
          {f.auth_type !== "none" && (
            <Field label="Secret" hint="Stored encrypted; only a fingerprint is ever displayed.">
              <Input type="password" autoComplete="off" required value={f.secret} onChange={(e) => setF({ ...f, secret: e.target.value })} />
            </Field>
          )}
          <Field label="Expires (recommended)"><Input type="datetime-local" value={f.expires_at} onChange={(e) => setF({ ...f, expires_at: e.target.value })} /></Field>
          <ErrorBox message={act.error} />
          <div className="flex justify-end gap-2"><Button type="button" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" pending={act.pending}>Save to vault</Button></div>
        </form>
      </Modal>
    </Card>
  );
}
