"use client";
import { Bot } from "lucide-react";
import Link from "next/link";
import { Badge, Card, CardBody, CardHeader, Mono, PageHeader, Spinner, StatusBadge, Table, Td, Th, Tr, fmtAgo } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Agent, AgentRun, KnowledgeMode } from "@/lib/types";
import { KNOWLEDGE_LABEL } from "@/lib/types";

export default function AgentsPage() {
  const { orgId } = useSession();
  const agents = useApi<Agent[]>("/api/v1/catalog/agents");
  const runs = useApi<AgentRun[]>(orgPath(orgId, "/agent-runs"), { poll: 10000 });
  return (
    <>
      <PageHeader title="AI Agents" subtitle="The Chief agent and its specialists. Each agent has a fixed tool registry and per-category permission policy; the policy engine refuses anything outside it, and agents cannot grant themselves permissions. Agents propose typed tasks; the policy engine authorizes them. Agents never execute commands, see raw credentials, or expand scope. Target content reaches the model only as fenced, untrusted data." />
      {agents.loading ? <Spinner /> : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {(agents.data ?? []).map((a) => (
            <Card key={a.key}>
              <CardBody>
                <div className="flex items-center gap-2">
                  <Bot className="h-4 w-4 text-accent" /><p className="font-medium text-ink">{a.name}</p>
                  {a.kind && <Badge tone={a.kind === "analysis" ? "violet" : "blue"} className="ml-auto">{a.kind}</Badge>}
                </div>
                <p className="mt-1.5 text-[12px] text-ink-2">{a.description}</p>
                {a.key !== "chief" && (
                  <div className="mt-2 space-y-1.5 text-[11.5px]">
                    <p className="text-ink-3">Tools: {a.tools?.length ? a.tools.map((t) => <Mono key={t} className="mr-1">{t}</Mono>) : <span>none (works on stored findings and evidence only)</span>}</p>
                    {a.categories.length > 0 && (
                      <Table>
                        <thead><tr><Th>Category</Th><Th>Min. knowledge</Th><Th>External Discovery</Th></tr></thead>
                        <tbody>{a.categories.map((c) => {
                          const p = a.permissions?.[c];
                          return (
                            <Tr key={c}><Td><Mono>{c}</Mono></Td>
                              <Td>{p ? KNOWLEDGE_LABEL[p.min_knowledge as KnowledgeMode] ?? p.min_knowledge : "—"}</Td>
                              <Td>{p?.external_discovery ? <Badge tone="green">allowed</Badge> : <Badge>authorized only</Badge>}</Td></Tr>);
                        })}</tbody>
                      </Table>)}
                  </div>)}
              </CardBody>
            </Card>))}
        </div>
      )}
      <Card className="mt-4">
        <CardHeader title="Agent runs" subtitle="Persistent orchestration state per assessment" />
        <Table>
          <thead><tr><Th>Assessment</Th><Th>Status</Th><Th>Phase</Th><Th>Planner</Th><Th>Tasks by agent</Th><Th>Started</Th></tr></thead>
          <tbody>{(runs.data ?? []).map((r) => (
            <Tr key={r.id}>
              <Td><Link className="text-ink hover:text-accent" href={`/operations/${r.assessment_id}`}>{r.assessment_id.slice(0, 8)}</Link></Td>
              <Td><StatusBadge status={r.status} /></Td><Td className="capitalize">{r.phase}</Td>
              <Td>{r.llm_provider === "none" ? "deterministic" : r.llm_provider}</Td>
              <Td className="text-[11.5px]">{Object.entries(r.tasks_by_agent).map(([k, v]) => `${k} ${v}`).join(" · ")}</Td>
              <Td>{fmtAgo(r.started_at)}</Td>
            </Tr>))}
          </tbody>
        </Table>
      </Card>
    </>
  );
}
