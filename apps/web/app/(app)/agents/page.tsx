"use client";
import { Bot } from "lucide-react";
import Link from "next/link";
import { Badge, Card, CardBody, CardHeader, PageHeader, Spinner, StatusBadge, Table, Td, Th, Tr, fmtAgo } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Agent, AgentRun } from "@/lib/types";

export default function AgentsPage() {
  const { orgId } = useSession();
  const agents = useApi<Agent[]>("/api/v1/catalog/agents");
  const runs = useApi<AgentRun[]>(orgPath(orgId, "/agent-runs"), { poll: 10000 });
  return (
    <>
      <PageHeader title="AI Agents" subtitle="Agents propose typed tasks; the policy engine authorizes them. Agents never execute commands, see raw credentials, or expand scope. Target content reaches the model only as fenced, untrusted data." />
      {agents.loading ? <Spinner /> : (
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {(agents.data ?? []).map((a) => (
            <Card key={a.key}>
              <CardBody>
                <div className="flex items-center gap-2"><Bot className="h-4 w-4 text-accent" /><p className="font-medium text-ink">{a.name}</p></div>
                <p className="mt-1.5 text-[12px] text-ink-2">{a.description}</p>
                <div className="mt-2 flex flex-wrap gap-1">{a.categories.map((c) => <Badge key={c}>{c}</Badge>)}</div>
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
