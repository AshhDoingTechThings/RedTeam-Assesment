"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import type { ModeCatalog } from "@/components/modes";
import { Button, Card, CardBody, CardHeader, Checkbox, ErrorBox, Field, Input, KV, Mono, Notice, Select, Spinner, Textarea } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Assessment, Asset, Category, Project } from "@/lib/types";

/**
 * External Discovery (Black Box) launch. No ownership verification is asked for, so the server synthesizes and signs
 * the narrowest possible scope itself: one host, passive categories only, robots honoured, low rate and budget.
 * Nothing chosen here can widen that: the request carries only the asset, categories and the acknowledgement.
 */
export function ExternalDiscoveryFlow({ initialProject, onBack }: { initialProject: string; onBack: () => void }) {
  const router = useRouter();
  const { orgId, can } = useSession();
  const modes = useApi<ModeCatalog>("/api/v1/catalog/modes");
  const projects = useApi<Project[]>(orgPath(orgId, "/projects"));
  const assets = useApi<Asset[]>(orgPath(orgId, "/assets"));
  const catalog = useApi<Category[]>("/api/v1/catalog/categories");
  const [projectId, setProjectId] = useState(initialProject);
  const [assetId, setAssetId] = useState("");
  const [registering, setRegistering] = useState(false);
  const [reg, setReg] = useState({ asset_type: "web_application", name: "", identifier: "" });
  const [cats, setCats] = useState<string[] | null>(null);
  const [ack, setAck] = useState(false);
  const [name, setName] = useState("");
  const [objective, setObjective] = useState("");
  const act = useAction();
  const regAct = useAction();

  const ed = modes.data?.external_discovery;
  const eligible = (assets.data ?? []).filter((a) => a.project_id === projectId && (ed?.asset_types ?? ["web_application", "api"]).includes(a.asset_type));
  const asset = eligible.find((a) => a.id === assetId);
  const chosen = cats ?? ed?.categories ?? [];

  useEffect(() => { if (!projectId && projects.data?.length === 1) setProjectId(projects.data[0].id); }, [projects.data, projectId]);
  useEffect(() => { if (asset && !name) setName(`${asset.name} external discovery`); }, [asset, name]);

  const register = () => regAct.run(async () => {
    const a = await api<Asset>(orgPath(orgId, `/projects/${projectId}/assets`), { body: { ...reg, criticality: "medium", attributes: {} } });
    await assets.reload();
    setAssetId(a.id);
    setRegistering(false);
    setReg({ asset_type: "web_application", name: "", identifier: "" });
  });

  const launch = () => act.run(async () => {
    const a = await api<Assessment>(orgPath(orgId, "/assessments"), {
      body: { assessment_mode: "external_black_box", asset_id: assetId, acknowledge: ack, name, objective, categories: chosen },
    });
    router.push(`/operations/${a.id}`);
  });

  if (modes.loading || projects.loading) return <Spinner />;
  const label = (key: string) => catalog.data?.find((c) => c.key === key)?.label ?? key;

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title="1. Public target" subtitle="One web application or API, reachable from the internet. Ownership verification is not required in this mode." />
        <CardBody className="space-y-3">
          <Field label="Project">
            <Select value={projectId} onChange={(e) => { setProjectId(e.target.value); setAssetId(""); }}>
              <option value="">Select a project</option>
              {(projects.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </Select>
          </Field>
          {projectId && !registering && (
            <Field label="Target" hint="Only web applications and APIs can be assessed without verification.">
              <div className="flex gap-2">
                <Select value={assetId} onChange={(e) => setAssetId(e.target.value)}>
                  <option value="">Select a target</option>
                  {eligible.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.identifier})</option>)}
                </Select>
                {can("asset:write") && <Button className="whitespace-nowrap" onClick={() => setRegistering(true)}>Add target</Button>}
              </div>
            </Field>
          )}
          {projectId && registering && (
            <div className="space-y-2 rounded-md border border-line p-3">
              <div className="grid gap-2 md:grid-cols-3">
                <Field label="Type">
                  <Select value={reg.asset_type} onChange={(e) => setReg({ ...reg, asset_type: e.target.value })}>
                    <option value="web_application">Web application</option>
                    <option value="api">API</option>
                  </Select>
                </Field>
                <Field label="Name"><Input value={reg.name} onChange={(e) => setReg({ ...reg, name: e.target.value })} /></Field>
                <Field label="Public URL"><Input placeholder="https://app.example.com" value={reg.identifier} onChange={(e) => setReg({ ...reg, identifier: e.target.value })} /></Field>
              </div>
              <p className="text-[11.5px] text-ink-3">The server resolves the host and refuses loopback, private, link-local and cloud-metadata addresses.</p>
              <ErrorBox message={regAct.error} />
              <div className="flex gap-2">
                <Button variant="primary" size="sm" pending={regAct.pending} disabled={!reg.name.trim() || !reg.identifier.trim()} onClick={register}>Add target</Button>
                <Button size="sm" onClick={() => setRegistering(false)}>Cancel</Button>
              </div>
            </div>
          )}
          {!projects.data?.length && <Notice tone="amber">Create a project first. <Link className="underline" href="/projects">Projects</Link></Notice>}
        </CardBody>
      </Card>

      {asset && ed && (
        <Card>
          <CardHeader title="2. Passive checks" subtitle="Fixed by policy. The scope is synthesized and signed by the server; it cannot be widened here." />
          <CardBody className="space-y-3">
            <div className="grid gap-1.5 md:grid-cols-2">
              {ed.categories.map((c) => (
                <Checkbox key={c} checked={chosen.includes(c)} label={label(c)} description={c}
                  onChange={(v) => setCats(v ? [...chosen, c] : chosen.filter((x) => x !== c))} />))}
            </div>
            <KV items={[
              ["Host", <Mono key="h">{asset.identifier}</Mono>],
              ["Rate limit", `${ed.rate_limit_rps} req/s · concurrency ${ed.max_concurrency} · budget ${ed.request_budget} requests`],
              ["Validity", `${ed.validity_hours} hours from launch`],
              ["Never requested", ed.excluded_paths.join(", ")],
              ["Launch limits", `${ed.daily_limit_per_org} per organization per day · ${ed.hourly_limit_per_target} per target per hour`],
            ]} />
            <Notice>No test identities, credentials, integrations, intrusive categories or approvals are available in this mode. robots.txt is honoured.</Notice>
          </CardBody>
        </Card>
      )}

      {asset && ed && (
        <Card>
          <CardHeader title="3. Acknowledge and launch" />
          <CardBody className="space-y-3">
            <Field label="Assessment name"><Input value={name} onChange={(e) => setName(e.target.value)} /></Field>
            <Field label="Objective" hint="Customer context for the Chief agent. It cannot override policy or scope."><Textarea value={objective} onChange={(e) => setObjective(e.target.value)} /></Field>
            <Checkbox checked={ack} onChange={setAck} label="I acknowledge these limitations" description={ed.acknowledgement} />
            <ErrorBox message={act.error} />
          </CardBody>
        </Card>
      )}

      <div className="flex justify-between">
        <Button onClick={onBack}>Back to mode selection</Button>
        <Button variant="primary" pending={act.pending} disabled={!asset || !ack || !name.trim() || chosen.length === 0} onClick={launch}>
          Start Black Box Assessment
        </Button>
      </div>
    </div>
  );
}
