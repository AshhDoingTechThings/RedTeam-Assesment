"use client";
import Link from "next/link";
import { ModeBadges } from "@/components/modes";
import { Button, Card, Empty, ErrorBox, PageHeader, Spinner, StatusBadge, Table, Td, Th, Tr, fmtAgo, fmtDate } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Approval, Assessment, Project } from "@/lib/types";

export default function OperationsPage() {
  const { orgId, can } = useSession();
  const list = useApi<Assessment[]>(orgPath(orgId, "/assessments"), { poll: 5000 });
  const approvals = useApi<Approval[]>(orgPath(orgId, "/approvals"), { poll: 5000 });
  const projects = useApi<Project[]>(orgPath(orgId, "/projects"));
  const pname = (id: string) => projects.data?.find((p) => p.id === id)?.name ?? "—";
  const pending = (id: string) => (approvals.data ?? []).filter((a) => a.assessment_id === id).length;
  return (
    <>
      <PageHeader title="Red Team Operations" subtitle="AI-planned assessments executed through typed tool adapters, inside signed authorizations, with human approval for intrusive steps."
        actions={(can("assessment:launch") || can("assessment:launch_black_box")) && <Link href="/operations/new"><Button variant="primary">New assessment</Button></Link>} />
      <Card>
        {list.loading ? <Spinner /> : list.error ? <div className="p-4"><ErrorBox message={list.error.message} /></div> :
          !list.data?.length ? <div className="p-4"><Empty title="No assessments yet" /></div> : (
          <Table>
            <thead><tr><Th>Assessment</Th><Th>Project</Th><Th>Mode</Th><Th>Status</Th><Th>Categories</Th><Th className="text-right">Requests</Th><Th>Started</Th><Th>Completed</Th></tr></thead>
            <tbody>{list.data.map((a) => (
              <Tr key={a.id}>
                <Td><Link href={`/operations/${a.id}`} className="font-medium text-ink hover:text-accent">{a.name}</Link>
                  {a.retest_of_id && <span className="ml-2 text-[11px] text-violet-300">retest</span>}
                  {a.status_detail && <p className="text-[11.5px] text-ink-3">{a.status_detail}</p>}</Td>
                <Td>{pname(a.project_id)}</Td>
                <Td><ModeBadges scope={a.authorization_scope} knowledge={a.knowledge_mode} /></Td>
                <Td><StatusBadge status={a.status} />{pending(a.id) > 0 && <span className="ml-1 text-[11px] text-amber-300">{pending(a.id)} approval(s)</span>}</Td>
                <Td className="tabular-nums">{a.categories.length}</Td>
                <Td className="text-right tabular-nums">{a.request_count}</Td>
                <Td>{fmtAgo(a.started_at ?? a.created_at)}</Td>
                <Td>{fmtDate(a.completed_at)}</Td>
              </Tr>))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
