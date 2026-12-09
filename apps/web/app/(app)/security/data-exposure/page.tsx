"use client";
import { DomainView } from "@/components/findings";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return (
    <>
      <PageHeader title="Data Exposure" />
      <DomainView categories={["data.exposure", "authz.access_control", "web.exposure"]} intro="Exposure is proven only with synthetic canary records: classified as suspected exposure, configuration weakness, confirmed authorization failure or verified synthetic data access. Real records are never extracted." />
    </>
  );
}
