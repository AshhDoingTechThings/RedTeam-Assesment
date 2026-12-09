"use client";
import { DomainView } from "@/components/findings";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return (
    <>
      <PageHeader title="API Security" />
      <DomainView categories={["api.security"]} intro="Operations discovered from in-scope OpenAPI documents, tested for missing authentication and excessive data exposure against the OWASP API Security Top 10." />
    </>
  );
}
