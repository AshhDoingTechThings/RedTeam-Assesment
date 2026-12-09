"use client";
import Link from "next/link";
import { useState } from "react";
import { Button, Card, Empty, ErrorBox, Field, Input, Modal, PageHeader, Select, Spinner, Table, Td, Textarea, Th, Tr, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Asset, Project } from "@/lib/types";

export default function ProjectsPage() {
  const { orgId, can } = useSession();
  const projects = useApi<Project[]>(orgPath(orgId, "/projects"));
  const assets = useApi<Asset[]>(orgPath(orgId, "/assets"));
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState({ name: "", description: "", environment: "staging" });
  const act = useAction();

  return (
    <>
      <PageHeader title="Projects" subtitle="A project groups the assets, test identities, scope policies and authorizations for one application or system."
        actions={can("project:write") && <Button variant="primary" onClick={() => setOpen(true)}>New project</Button>} />
      <Card>
        {projects.loading ? <Spinner /> : projects.error ? <div className="p-4"><ErrorBox message={projects.error.message} /></div> :
          !projects.data?.length ? <div className="p-4"><Empty title="No projects yet">Create a project to register your first target.</Empty></div> : (
          <Table>
            <thead><tr><Th>Name</Th><Th>Environment</Th><Th>Assets</Th><Th>Verified</Th><Th>Created</Th></tr></thead>
            <tbody>{projects.data.map((p) => {
              const a = (assets.data ?? []).filter((x) => x.project_id === p.id);
              return (
                <Tr key={p.id}>
                  <Td><Link className="font-medium text-ink hover:text-accent" href={`/projects/${p.id}`}>{p.name}</Link>
                    {p.description && <p className="text-[11.5px] text-ink-3">{p.description}</p>}</Td>
                  <Td className="capitalize">{p.environment}</Td>
                  <Td className="tabular-nums">{a.length}</Td>
                  <Td className="tabular-nums">{a.filter((x) => x.verification_status === "verified").length}</Td>
                  <Td>{fmtDate(p.created_at)}</Td>
                </Tr>);
            })}</tbody>
          </Table>
        )}
      </Card>
      <Modal open={open} onClose={() => setOpen(false)} title="New project">
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); act.run(async () => {
          const p = await api<Project>(orgPath(orgId, "/projects"), { body: form });
          setOpen(false); window.location.assign(`/projects/${p.id}`);
        }); }}>
          <Field label="Name"><Input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
          <Field label="Description"><Textarea value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
          <Field label="Environment" hint="Production assessments are restricted to passive and safe-active checks unless explicitly approved.">
            <Select value={form.environment} onChange={(e) => setForm({ ...form, environment: e.target.value })}>
              <option value="development">Development</option><option value="staging">Staging</option><option value="production">Production</option>
            </Select>
          </Field>
          <ErrorBox message={act.error} />
          <div className="flex justify-end gap-2"><Button type="button" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" pending={act.pending}>Create</Button></div>
        </form>
      </Modal>
    </>
  );
}
