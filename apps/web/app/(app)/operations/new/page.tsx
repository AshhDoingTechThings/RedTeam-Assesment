"use client";
import { Check, CircleAlert } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { ExternalDiscoveryFlow } from "@/components/external-discovery";
import { KNOWLEDGE_RANK, KnowledgeSelector, ModeBadges, ModeCards, type ModeCatalog } from "@/components/modes";
import { MODE_TONE } from "@/components/project/scope";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, ErrorBox, Field, Input, KV, Mono, Notice, PageHeader, Select, Textarea, cn, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Assessment, Asset, AuthorizationRec, Canary, Category, Identity, KnowledgeMode, Project } from "@/lib/types";
import { KNOWLEDGE_LABEL } from "@/lib/types";

const STEPS = ["Target", "Authorization & scope", "Knowledge", "Test categories", "Authentication", "Review & launch"] as const;

function AuthorizedWizard({ initialProject, onBack }: { initialProject: string; onBack: () => void }) {
  const router = useRouter();
  const { orgId } = useSession();
  const [step, setStep] = useState(0);
  const [projectId, setProjectId] = useState(initialProject);
  const [knowledge, setKnowledge] = useState<KnowledgeMode>("black_box");
  const [authId, setAuthId] = useState("");
  const [cats, setCats] = useState<string[]>([]);
  const [identityIds, setIdentityIds] = useState<string[]>([]);
  const [name, setName] = useState("");
  const [objective, setObjective] = useState("");
  const act = useAction();

  const projects = useApi<Project[]>(orgPath(orgId, "/projects"));
  const assets = useApi<Asset[]>(orgPath(orgId, "/assets"));
  const auths = useApi<AuthorizationRec[]>(orgPath(orgId, "/authorizations"));
  const catalog = useApi<Category[]>("/api/v1/catalog/categories");
  const modes = useApi<ModeCatalog>("/api/v1/catalog/modes");
  const identities = useApi<Identity[]>(projectId ? orgPath(orgId, `/projects/${projectId}/identities`) : null);
  const canaries = useApi<Canary[]>(projectId ? orgPath(orgId, `/projects/${projectId}/canaries`) : null);

  const project = projects.data?.find((p) => p.id === projectId);
  const projectAssets = (assets.data ?? []).filter((a) => a.project_id === projectId);
  const now = Date.now();
  const activeAuths = (auths.data ?? []).filter((a) => a.project_id === projectId && !a.revoked_at && new Date(a.expires_at).getTime() > now);
  const auth = activeAuths.find((a) => a.id === authId);
  const snapshot = (auth?.scope_snapshot ?? {}) as { allowed_categories?: string[]; allowed_hosts?: string[]; max_requests_per_second?: number; max_requests_total?: number; assets?: { name: string; identifier: string }[] };
  const authorized = useMemo(() => new Set(snapshot.allowed_categories ?? []), [snapshot.allowed_categories]);
  // A category needs at least the knowledge it consumes: Grey Box for identities, White Box for code/db/cloud access.
  const minKnowledge = modes.data?.category_min_knowledge;
  const needs = (key: string): KnowledgeMode => minKnowledge?.[key] ?? "black_box";
  const knows = (key: string) => KNOWLEDGE_RANK[needs(key)] <= KNOWLEDGE_RANK[knowledge];
  const allowed = useMemo(() => new Set([...authorized].filter(
    (c) => KNOWLEDGE_RANK[minKnowledge?.[c] ?? "black_box"] <= KNOWLEDGE_RANK[knowledge])), [authorized, knowledge, minKnowledge]);
  const activeIds = (identities.data ?? []).filter((i) => i.active);

  useEffect(() => { if (activeAuths.length === 1 && !authId) setAuthId(activeAuths[0].id); }, [activeAuths, authId]);
  useEffect(() => { setCats((c) => c.filter((x) => allowed.has(x))); }, [allowed]);
  useEffect(() => { if (knowledge === "black_box") setIdentityIds([]); }, [knowledge]);
  useEffect(() => { if (project && !name) setName(`${project.name} security assessment`); }, [project, name]);

  const checklist: [string, boolean, string][] = [
    ["At least one asset registered", projectAssets.length > 0, `/projects/${projectId}`],
    ["Ownership verified", projectAssets.some((a) => a.verification_status === "verified"), `/projects/${projectId}`],
    ["Active signed authorization", activeAuths.length > 0, `/projects/${projectId}`],
  ];
  const needsIdentity = cats.some((c) => catalog.data?.find((x) => x.key === c)?.requires_identity);
  const intrusive = cats.filter((c) => catalog.data?.find((x) => x.key === c)?.mode === "intrusive");
  const canNext = [!!project && checklist.every((c) => c[1]), !!auth, true, cats.length > 0, true, name.trim().length > 0][step];

  const launch = () => act.run(async () => {
    const a = await api<Assessment>(orgPath(orgId, "/assessments"), { body: { assessment_mode: "authorized_full", authorization_scope: "authorized_adversarial", knowledge_mode: knowledge,
      authorization_id: authId, name, objective, categories: cats, identity_ids: identityIds } });
    router.push(`/operations/${a.id}`);
  });

  return (
    <>
      <PageHeader title="Authorized Full Red Team" subtitle="The Chief agent plans tasks only inside the signed authorization you select. It cannot add targets, categories or tools." actions={<Button onClick={onBack}>Change mode</Button>} />
      <ol className="mb-4 flex flex-wrap gap-2">
        {STEPS.map((s, i) => (
          <li key={s} className={cn("flex items-center gap-2 rounded-md border px-3 py-1.5 text-[12px]",
            i === step ? "border-accent bg-accent/10 text-ink" : i < step ? "border-line text-ink-2" : "border-line text-ink-3")}>
            <span className={cn("flex h-4 w-4 items-center justify-center rounded-full text-[10px]", i < step ? "bg-emerald-600 text-white" : "bg-panel-2")}>
              {i < step ? <Check className="h-3 w-3" /> : i + 1}</span>{s}
          </li>))}
      </ol>
      <Card>
        <CardBody className="space-y-4">
          {step === 0 && (
            <>
              <Field label="Project">
                <Select value={projectId} onChange={(e) => { setProjectId(e.target.value); setAuthId(""); setIdentityIds([]); }}>
                  <option value="">Select a project</option>
                  {(projects.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.name} ({p.environment})</option>)}
                </Select>
              </Field>
              {project && (
                <div className="space-y-1.5">
                  <p className="text-[11.5px] font-medium text-ink-2">Prerequisites</p>
                  {checklist.map(([label, ok, href]) => (
                    <div key={label} className="flex items-center gap-2 text-[12.5px]">
                      {ok ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <CircleAlert className="h-3.5 w-3.5 text-amber-400" />}
                      <span className={ok ? "text-ink-2" : "text-ink"}>{label}</span>
                      {!ok && <Link href={href} className="text-[11.5px] text-accent hover:underline">Set up</Link>}
                    </div>))}
                  <p className="pt-1 text-[11.5px] text-ink-3">Environment: <span className="capitalize text-ink-2">{project.environment}</span> — set per project; production assessments get the strictest defaults.</p>
                </div>
              )}
            </>
          )}
          {step === 1 && (
            <>
              <Field label="Signed authorization">
                <Select value={authId} onChange={(e) => setAuthId(e.target.value)}>
                  <option value="">Select</option>
                  {activeAuths.map((a) => <option key={a.id} value={a.id}>{a.record_hash.slice(0, 12)}… valid until {fmtDate(a.expires_at)}</option>)}
                </Select>
              </Field>
              {auth && <KV items={[
                ["Assets", (snapshot.assets ?? []).map((a) => `${a.name} (${a.identifier})`).join(", ")],
                ["Hosts", <Mono key="h">{(snapshot.allowed_hosts ?? []).join(", ")}</Mono>],
                ["Rate limit", `${snapshot.max_requests_per_second} req/s · budget ${snapshot.max_requests_total} requests`],
                ["Statement", auth.statement]]} />}
              <Notice>Scope is fixed by this record. Out-of-scope redirects, links and discovered hosts are recorded but never requested.</Notice>
            </>
          )}
          {step === 2 && (
            <div className="space-y-3">
              <p className="text-[12.5px] text-ink-2">Knowledge is independent of authorization: a Black Box engagement still runs every active and intrusive technique the signed authorization permits. Knowledge decides only what internal information the agents receive.</p>
              <KnowledgeSelector value={knowledge} onChange={setKnowledge} />
              {[...authorized].some((c) => !knows(c)) && (
                <Notice tone="amber">Authorized categories that need more knowledge than {KNOWLEDGE_LABEL[knowledge]}: {[...authorized].filter((c) => !knows(c)).join(", ")}. They will be reported as not tested.</Notice>)}
            </div>
          )}
          {step === 3 && (
            <div className="space-y-1.5">
              {(catalog.data ?? []).map((c) => (
                <div key={c.key} className="flex items-start justify-between gap-3 rounded-md border border-line px-3 py-2">
                  <Checkbox disabled={!allowed.has(c.key)} checked={cats.includes(c.key)}
                    onChange={(v) => setCats(v ? [...cats, c.key] : cats.filter((x) => x !== c.key))}
                    label={c.label} description={allowed.has(c.key) ? c.description : !authorized.has(c.key) ? "Not permitted by the selected authorization" : `Needs ${KNOWLEDGE_LABEL[needs(c.key)]} knowledge`} />
                  <div className="flex shrink-0 gap-1">
                    {c.requires_identity && <Badge>needs identity</Badge>}
                    <Badge tone={MODE_TONE[c.mode]}>{c.mode.replace("_", " ")}</Badge>
                  </div>
                </div>))}
              {intrusive.length > 0 && <Notice tone="amber">Intrusive categories ({intrusive.join(", ")}) pause for explicit human approval before any request is sent.</Notice>}
            </div>
          )}
          {step === 4 && knowledge === "black_box" && (
            <Notice>Black Box: no test identities are given to the agents. Testing runs unauthenticated, as an external attacker would. Choose Grey or White Box knowledge to use identities.</Notice>
          )}
          {step === 4 && knowledge !== "black_box" && (
            <div className="space-y-2">
              <p className="text-[12.5px] text-ink-2">Select the test identities the agents may use. Credentials stay in the vault and are sealed for scanner workers only.</p>
              {!activeIds.length && <Notice tone="amber">No test identities. Authentication, access-control and data-exposure checks will be reported as untested. <Link className="underline" href={`/projects/${projectId}`}>Add identities</Link></Notice>}
              {activeIds.map((i) => (
                <Checkbox key={i.id} checked={identityIds.includes(i.id)} onChange={(v) => setIdentityIds(v ? [...identityIds, i.id] : identityIds.filter((x) => x !== i.id))}
                  label={`${i.name} — ${i.role_label}`} description={`${i.auth_type} · fingerprint ${i.credential_fingerprint || "n/a"}`} />))}
              {needsIdentity && identityIds.length < 2 && <Notice>Access-control testing needs at least two identities (an owner and a non-owner) plus canaries ({(canaries.data ?? []).length} configured).</Notice>}
            </div>
          )}
          {step === 5 && (
            <>
              <Field label="Assessment name"><Input required value={name} onChange={(e) => setName(e.target.value)} /></Field>
              <Field label="Objective" hint="Given to the Chief agent as customer context. It cannot override policy or scope."><Textarea value={objective} onChange={(e) => setObjective(e.target.value)} /></Field>
              <KV items={[["Project", project?.name ?? ""], ["Mode", <ModeBadges key="m" scope="authorized_adversarial" knowledge={knowledge} />], ["Categories", cats.join(", ")], ["Identities", `${identityIds.length} selected`],
                ["Approval gates", intrusive.length ? intrusive.join(", ") : "None (passive / safe-active only)"]]} />
              <ErrorBox message={act.error} />
            </>
          )}
        </CardBody>
        <div className="flex justify-between border-t border-line px-4 py-3">
          <Button onClick={() => setStep(Math.max(0, step - 1))} disabled={step === 0}>Back</Button>
          {step < STEPS.length - 1
            ? <Button variant="primary" disabled={!canNext} onClick={() => setStep(step + 1)}>Continue</Button>
            : <Button variant="primary" disabled={!canNext} pending={act.pending} onClick={launch}>Launch assessment</Button>}
        </div>
      </Card>
      <Card className="mt-4"><CardHeader title="What happens next" subtitle="Recon maps the authorized surface → the Chief agent re-plans → specialists run via typed adapters → evidence is verified → remediation and report. Every step is audited." /></Card>
    </>
  );
}

function ModeSelection() {
  const params = useSearchParams();
  const router = useRouter();
  const { can } = useSession();
  const mode = params.get("mode");
  const project = params.get("project") ?? "";
  const go = (m: string | null) => {
    const q = new URLSearchParams(params.toString());
    if (m) q.set("mode", m); else q.delete("mode");
    router.replace(`/operations/new${q.toString() ? `?${q}` : ""}`);
  };
  if (mode === "external") {
    return (
      <>
        <PageHeader title="External Discovery · Black Box" subtitle="Public attack surface intelligence. Passive and non-invasive; results are indicators that need owner-authorized validation." />
        <ExternalDiscoveryFlow initialProject={project} onBack={() => go(null)} />
      </>);
  }
  if (mode === "authorized") return <AuthorizedWizard initialProject={project} onBack={() => go(null)} />;
  return (
    <>
      <PageHeader title="New assessment" subtitle="Choose how the target may be tested. The mode is fixed when the assessment is created and is recorded in every task, finding, report and audit entry." />
      <ModeCards canExternal={can("assessment:launch_black_box")} canAuthorized={can("assessment:launch")}
        onExternal={() => go("external")} onAuthorized={() => go("authorized")} />
    </>);
}

export default function NewAssessmentPage() {
  return <Suspense><ModeSelection /></Suspense>;
}
