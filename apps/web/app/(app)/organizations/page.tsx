"use client";
import { useState } from "react";
import { Badge, Button, Card, CardHeader, ErrorBox, Field, Input, PageHeader, Select, Spinner, Table, Td, Th, Tr } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Member } from "@/lib/types";

const ROLE_DESC: Record<string, string> = {
  owner: "Everything, including authorizations, approvals and member management",
  admin: "Scope, authorizations, identities, integrations, approvals, audit",
  analyst: "Projects, assets, launch assessments, triage findings, evidence, reports",
  viewer: "Read-only; no evidence access",
};

export default function OrganizationsPage() {
  const { me, org, orgId, can, switchOrg } = useSession();
  const members = useApi<Member[]>(orgPath(orgId, "/members"));
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("analyst");
  const act = useAction();
  return (
    <>
      <PageHeader title="Organizations" subtitle="Tenants are isolated at the API layer and by PostgreSQL row-level security." />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader title="Your memberships" />
          <Table>
            <tbody>{me.memberships.map((m) => (
              <Tr key={m.org_id}>
                <Td className="text-ink">{m.org_name}</Td><Td><Badge>{m.role}</Badge></Td>
                <Td className="text-right">{m.org_id === org.org_id ? <Badge tone="green">current</Badge> : <Button size="sm" onClick={() => switchOrg(m.org_id)}>Switch</Button>}</Td>
              </Tr>))}
            </tbody>
          </Table>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader title={`Members of ${org.org_name}`} />
          {members.loading ? <Spinner /> : (
            <Table>
              <thead><tr><Th>Member</Th><Th>Role</Th><Th>MFA</Th></tr></thead>
              <tbody>{(members.data ?? []).map((m) => (
                <Tr key={m.user_id}>
                  <Td><p className="text-ink">{m.full_name || m.email}</p><p className="text-[11.5px] text-ink-3">{m.email}</p></Td>
                  <Td><Badge>{m.role}</Badge></Td>
                  <Td>{m.mfa_enabled ? <Badge tone="green">enabled</Badge> : <Badge tone="amber">not enabled</Badge>}</Td>
                </Tr>))}
              </tbody>
            </Table>
          )}
          {can("org:manage") && (
            <form className="flex items-end gap-2 border-t border-line p-4" onSubmit={(e) => { e.preventDefault(); act.run(async () => {
              await api(orgPath(orgId, "/members"), { body: { email, role } }); setEmail(""); members.reload();
            }); }}>
              <Field label="Add or update member (must already be registered)" className="flex-1"><Input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></Field>
              <Field label="Role"><Select value={role} onChange={(e) => setRole(e.target.value)}>{Object.keys(ROLE_DESC).map((r) => <option key={r}>{r}</option>)}</Select></Field>
              <Button variant="primary" pending={act.pending}>Save</Button>
            </form>)}
          <div className="px-4 pb-4"><ErrorBox message={act.error} /></div>
        </Card>
      </div>
      <Card className="mt-4">
        <CardHeader title="Roles" />
        <Table><tbody>{Object.entries(ROLE_DESC).map(([r, d]) => <Tr key={r}><Td className="w-32 text-ink">{r}</Td><Td>{d}</Td></Tr>)}</tbody></Table>
      </Card>
    </>
  );
}
