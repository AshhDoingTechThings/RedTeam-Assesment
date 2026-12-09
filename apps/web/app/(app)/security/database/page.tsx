"use client";
import { DomainView } from "@/components/findings";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return (
    <>
      <PageHeader title="Database Security" />
      <DomainView categories={["db.config_audit"]} intro="Read-only catalog audit through an owner-provided connection: superuser roles, PUBLIC privileges, row-level security on tenant tables, TLS and password hashing. User tables are never queried." />
    </>
  );
}
