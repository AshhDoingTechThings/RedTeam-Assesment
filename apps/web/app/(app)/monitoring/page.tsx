"use client";
import Link from "next/link";
import { useState } from "react";
import { Button, Card, CardHeader, Checkbox, Empty, ErrorBox, Field, Input, Modal, PageHeader, Select, StatusBadge, Table, Td, Th, Tr, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { AuthorizationRec, Category, Identity, Monitoring, Project } from "@/lib/types";

export default function MonitoringPage() {
  const { orgId, can } = useSession();
  const schedules = useApi<Monitoring[]>(orgPath(orgId, "/monitoring"));
  const projects = useApi<Project[]>(orgPath(orgId, "/projects"));
  const auths = useApi<AuthorizationRec[]>(orgPath(orgId, "/authorizations"));
  const catalog = useApi<Category[]>("/api/v1/catalog/categories");
  const [open, setOpen] = useState(false);
  const [f, setF] = useState({ project: "", auth: "", name: "", interval: "24" });
  const [cats, setCats] = useState<string[]>([]);
  const [ids, setIds] = useState<string[]>([]);
  const identities = useApi<Identity[]>(f.project ? orgPath(orgId, `/projects/${f.project}/identities`) : null);
  const act = useAction();
  const active = (auths.data ?? []).filter((a) => a.project_id === f.project && !a.revoked_at && new Date(a.expires_at).getTime() > Date.now());
  const allowed = new Set(((active.find((a) => a.id === f.auth)?.scope_snapshot ?? {}) as { allowed_categories?: string[] }).allowed_categories ?? []);
  const pname = (id: string) => projects.data?.find((p) => p.id === id)?.name ?? "—";

  return (
    <>
      <PageHeader title="Continuous Monitoring" subtitle="Scheduled re-assessments inside an existing signed authorization. Monitoring stops automatically when the authorization expires or is revoked; it never renews scope."
        actions={can("monitoring:write") && <Button variant="primary" onClick={() => setOpen(true)}>New schedule</Button>} />
      <Card>
        {!schedules.data?.length ? <div className="p-4"><Empty title="No monitoring schedules" /></div> : (
          <Table>
            <thead><tr><Th>Schedule</Th><Th>Project</Th><Th>Interval</Th><Th>Categories</Th><Th>Next run</Th><Th>Last run</Th><Th>State</Th><Th /></tr></thead>
            <tbody>{schedules.data.map((s) => (
              <Tr key={s.id}>
                <Td className="text-ink">{s.name}</Td><Td>{pname(s.project_id)}</Td><Td>every {s.interval_hours}h</Td>
                <Td className="tabular-nums">{s.categories.length}</Td><Td>{fmtDate(s.next_run_at)}</Td>
                <Td>{s.last_assessment_id ? <Link className="text-accent" href={`/operations/${s.last_assessment_id}`}>view</Link> : "—"}</Td>
                <Td><StatusBadge status={s.enabled ? "enabled" : "cancelled"} label={s.enabled ? "enabled" : "paused"} /></Td>
                <Td className="text-right">{can("monitoring:write") && <Button size="sm" onClick={() => act.run(async () => {
                  await api(orgPath(orgId, `/monitoring/${s.id}/toggle`), { method: "POST" }); schedules.reload();
                })}>{s.enabled ? "Pause" : "Resume"}</Button>}</Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
        <ErrorBox message={act.error} />
      </Card>
      <Modal open={open} onClose={() => setOpen(false)} title="New monitoring schedule" wide>
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); act.run(async () => {
          await api(orgPath(orgId, `/projects/${f.project}/monitoring`), { body: { authorization_id: f.auth, name: f.name, categories: cats, identity_ids: ids, interval_hours: Number(f.interval) } });
          setOpen(false); schedules.reload();
        }); }}>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Project"><Select required value={f.project} onChange={(e) => { setF({ ...f, project: e.target.value, auth: "" }); setCats([]); setIds([]); }}>
              <option value="">Select</option>{(projects.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</Select></Field>
            <Field label="Authorization"><Select required value={f.auth} onChange={(e) => { setF({ ...f, auth: e.target.value }); setCats([]); }}>
              <option value="">Select</option>{active.map((a) => <option key={a.id} value={a.id}>{a.record_hash.slice(0, 12)}… until {fmtDate(a.expires_at)}</option>)}</Select></Field>
            <Field label="Name"><Input required value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
            <Field label="Interval (hours)"><Input type="number" min="1" max="720" value={f.interval} onChange={(e) => setF({ ...f, interval: e.target.value })} /></Field>
          </div>
          <Field label="Categories (passive and safe-active only; intrusive tests always need a person)">
            <div className="grid grid-cols-2 gap-1 pt-1">{(catalog.data ?? []).filter((c) => c.mode !== "intrusive").map((c) => (
              <Checkbox key={c.key} disabled={!allowed.has(c.key)} checked={cats.includes(c.key)} label={c.label}
                onChange={(v) => setCats(v ? [...cats, c.key] : cats.filter((x) => x !== c.key))} />))}</div>
          </Field>
          <Field label="Identities"><div className="flex flex-wrap gap-3 pt-1">{(identities.data ?? []).filter((i) => i.active).map((i) => (
            <Checkbox key={i.id} checked={ids.includes(i.id)} label={i.name} onChange={(v) => setIds(v ? [...ids, i.id] : ids.filter((x) => x !== i.id))} />))}</div></Field>
          <ErrorBox message={act.error} />
          <div className="flex justify-end gap-2"><Button type="button" onClick={() => setOpen(false)}>Cancel</Button><Button variant="primary" disabled={!cats.length} pending={act.pending}>Create schedule</Button></div>
        </form>
      </Modal>
    </>
  );
}
