"use client";
import { DomainView } from "@/components/findings";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return (
    <>
      <PageHeader title="Cloud Security" />
      <DomainView categories={["cloud.config_audit"]} intro="Read-only AWS configuration audit (public storage, root keys, IAM users without MFA) through an approved cloud integration. Checks that could not run are reported as not tested." />
    </>
  );
}
