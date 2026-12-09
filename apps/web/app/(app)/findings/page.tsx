"use client";
import { useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";
import { FindingFilters, FindingsTable } from "@/components/findings";
import { Card, CardHeader, ErrorBox, Input, PageHeader, Spinner } from "@/components/ui";
import { orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Finding } from "@/lib/types";

function Vulnerabilities() {
  const { orgId } = useSession();
  const params = useSearchParams();
  const assessment = params.get("assessment");
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [q, setQ] = useState("");
  const qs = new URLSearchParams(Object.entries({ ...filters, ...(assessment ? { assessment_id: assessment } : {}) }).filter(([, v]) => v)).toString();
  const { data, error, loading } = useApi<Finding[]>(orgPath(orgId, `/findings${qs ? `?${qs}` : ""}`));
  const shown = useMemo(() => (data ?? []).filter((f) => !q || `${f.title} ${f.endpoint} ${f.category} ${f.cwe}`.toLowerCase().includes(q.toLowerCase())), [data, q]);
  return (
    <>
      <PageHeader title="Vulnerabilities" subtitle="Deduplicated findings with history. Verification states: confirmed (proven with evidence), validated (reproducible weakness), suspected (indicator only), unverified." />
      <Card>
        <CardHeader title={`${shown.length} finding(s)${assessment ? " in this assessment" : ""}`} actions={<>
          <Input className="w-56" placeholder="Search title, endpoint, CWE" value={q} onChange={(e) => setQ(e.target.value)} />
          <FindingFilters value={filters} onChange={setFilters} /></>} />
        {loading ? <Spinner /> : error ? <div className="p-4"><ErrorBox message={error.message} /></div> : <FindingsTable findings={shown} />}
      </Card>
    </>
  );
}

export default function Page() {
  return <Suspense><Vulnerabilities /></Suspense>;
}
