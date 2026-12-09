"use client";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { AssetsTab } from "@/components/project/assets";
import { CanariesTab } from "@/components/project/canaries";
import { IdentitiesTab } from "@/components/project/identities";
import { ScopeTab } from "@/components/project/scope";
import { Button, ErrorBox, PageHeader, Spinner, Tabs } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Project } from "@/lib/types";

type Tab = "assets" | "identities" | "canaries" | "scope";

export default function ProjectPage() {
  const { id } = useParams<{ id: string }>();
  const { orgId, can } = useSession();
  const { data: project, error, loading } = useApi<Project>(orgPath(orgId, `/projects/${id}`));
  const [tab, setTab] = useState<Tab>("assets");
  if (loading) return <Spinner />;
  if (error || !project) return <ErrorBox message={error?.message ?? "Project not found"} />;
  return (
    <>
      <PageHeader title={project.name} subtitle={<>{project.description || "Project workspace"} · <span className="capitalize">{project.environment}</span> environment</>}
        actions={can("assessment:launch") && <Link href={`/operations/new?project=${project.id}`}><Button variant="primary">Launch assessment</Button></Link>} />
      <ol className="mb-4 grid grid-cols-4 gap-2 text-[11.5px]">
        {["1 · Register and verify assets", "2 · Add test identities", "3 · Create canaries", "4 · Define scope and sign authorization"].map((s, i) => (
          <li key={s} className="rounded-md border border-line bg-panel px-3 py-2 text-ink-2">
            <button className="text-left hover:text-ink" onClick={() => setTab((["assets", "identities", "canaries", "scope"] as Tab[])[i])}>{s}</button>
          </li>))}
      </ol>
      <Tabs<Tab> value={tab} onChange={setTab} tabs={[
        { key: "assets", label: "Assets & ownership" }, { key: "identities", label: "Test identities" },
        { key: "canaries", label: "Canaries" }, { key: "scope", label: "Scope & authorization" }]} />
      {tab === "assets" && <AssetsTab projectId={project.id} />}
      {tab === "identities" && <IdentitiesTab projectId={project.id} />}
      {tab === "canaries" && <CanariesTab projectId={project.id} />}
      {tab === "scope" && <ScopeTab project={project} />}
    </>
  );
}
