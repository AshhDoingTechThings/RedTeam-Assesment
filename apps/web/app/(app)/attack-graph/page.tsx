"use client";
import { Background, Controls, MarkerType, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { AttackPathsPanel } from "@/components/attack-paths";
import { Card, CardHeader, Empty, ErrorBox, PageHeader, Select, Spinner } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Assessment, GraphNode, Project } from "@/lib/types";

const COLUMN: Record<GraphNode["type"], number> = { source: 0, asset: 300, finding: 640, impact: 1020 };
const BORDER: Record<string, string> = { critical: "#ef4444", high: "#f18a59", medium: "#fbb315", low: "#338ced", info: "#6b7a96" };

function label(n: GraphNode) {
  if (n.type === "asset") {
    return (
      <div className="text-left">
        <p className="text-[12px] font-semibold text-ink">{n.label}</p>
        <p className="text-[10.5px] text-ink-3">{n.asset_type?.replace("_", " ")} · {n.criticality} criticality</p>
        <p className="text-[10.5px] text-ink-3">{n.routes ?? 0} routes · {n.api_operations ?? 0} API operations</p>
      </div>);
  }
  if (n.type === "finding") {
    return (
      <div className="text-left">
        <p className="text-[10px] font-bold uppercase tracking-wide" style={{ color: BORDER[n.severity ?? "info"] }}>{n.severity} · {n.verification}</p>
        <p className="text-[11.5px] text-ink">{n.label}</p>
      </div>);
  }
  return <p className="text-[12px] font-medium text-ink">{n.label}</p>;
}

export default function AttackGraphPage() {
  const router = useRouter();
  const { orgId } = useSession();
  const projects = useApi<Project[]>(orgPath(orgId, "/projects"));
  const [projectId, setProjectId] = useState("");
  const [assessmentId, setAssessmentId] = useState("");
  const assessments = useApi<Assessment[]>(orgPath(orgId, "/assessments"));
  const projectRuns = (assessments.data ?? []).filter((a) => a.project_id === projectId);
  useEffect(() => {
    const runs = (assessments.data ?? []).filter((a) => a.project_id === projectId);
    setAssessmentId(runs.find((a) => a.status === "completed")?.id ?? runs[0]?.id ?? "");
  }, [projectId, assessments.data]);
  useEffect(() => { if (!projectId && projects.data?.length) setProjectId(projects.data[0].id); }, [projects.data, projectId]);
  const graph = useApi<{ nodes: GraphNode[]; edges: { source: string; target: string; label: string }[] }>(
    projectId ? orgPath(orgId, `/attack-graph?project_id=${projectId}`) : null);

  const { nodes, edges } = useMemo(() => {
    const g = graph.data;
    if (!g) return { nodes: [] as Node[], edges: [] as Edge[] };
    const rows: Record<string, number> = {};
    const nodes: Node[] = g.nodes.map((n) => {
      const row = (rows[n.type] = (rows[n.type] ?? -1) + 1);
      const sev = n.severity ?? "info";
      return {
        id: n.id, position: { x: COLUMN[n.type], y: row * (n.type === "finding" ? 78 : 110) + (n.type === "source" ? 40 : 0) },
        data: { label: label(n), findingId: n.finding_id },
        sourcePosition: "right" as Node["sourcePosition"], targetPosition: "left" as Node["targetPosition"],
        style: {
          width: n.type === "finding" ? 300 : 240, background: n.type === "impact" ? "#2a1218" : "#0f172a", color: "#e2e8f0",
          border: `1px solid ${n.type === "finding" ? BORDER[sev] : n.type === "impact" ? "#ef4444" : "#2b3a5c"}`,
          borderLeftWidth: n.type === "finding" ? 4 : 1, borderRadius: 8, padding: 8, cursor: n.finding_id ? "pointer" : "default",
        },
      };
    });
    const edges: Edge[] = g.edges.map((e, i) => ({
      id: `e${i}`, source: e.source, target: e.target, label: e.label, animated: e.target.startsWith("impact:"),
      style: { stroke: "#2b3a5c", strokeWidth: 1.5 }, labelStyle: { fill: "#6b7a96", fontSize: 10 },
      labelBgStyle: { fill: "#0a101c" }, markerEnd: { type: MarkerType.ArrowClosed, color: "#2b3a5c" },
    }));
    return { nodes, edges };
  }, [graph.data]);

  const height = Math.max(480, ...nodes.map((n) => n.position.y + 140));
  return (
    <>
      <PageHeader title="Attack Path Graph" subtitle="Built from real open findings and discovered surface: reachable asset → weakness → proven impact. Impact nodes appear only for validated or confirmed findings." />
      <Card>
        <CardHeader title="Attack paths" actions={<Select className="w-60" value={projectId} onChange={(e) => setProjectId(e.target.value)}>
          {(projects.data ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}</Select>} />
        {graph.loading ? <Spinner /> : graph.error ? <div className="p-4"><ErrorBox message={graph.error.message} /></div> :
          nodes.length <= 1 ? <div className="p-4"><Empty title="No attack paths">No assets or open findings in this project yet.</Empty></div> : (
          <div style={{ height }} className="bg-bg">
            <ReactFlow nodes={nodes} edges={edges} fitView minZoom={0.3} nodesConnectable={false} colorMode="dark"
              onNodeClick={(_, n) => { const fid = (n.data as { findingId?: string }).findingId; if (fid) router.push(`/findings/${fid}`); }}>
              <Background color="#1e2a44" gap={20} />
              <Controls showInteractive={false} />
            </ReactFlow>
          </div>
        )}
      </Card>
      <div className="mt-4">
        <Card className="mb-3">
          <CardHeader title="Verified vs hypothetical paths" subtitle="Per assessment: entry point → authentication boundary → weakness → data or control failure. Risk is scored from verified evidence only."
            actions={<Select className="w-72" value={assessmentId} onChange={(e) => setAssessmentId(e.target.value)}>
              <option value="">Select an assessment</option>
              {projectRuns.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.status})</option>)}</Select>} />
        </Card>
        {assessmentId && <AttackPathsPanel key={assessmentId} assessmentId={assessmentId} live={false} />}
      </div>
    </>
  );
}
