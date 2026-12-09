"use client";
import { DomainView } from "@/components/findings";
import { PageHeader } from "@/components/ui";

export default function Page() {
  return (
    <>
      <PageHeader title="Authentication Security" />
      <DomainView categories={["auth.session", "auth.session_invalidation"]} intro="Session cookie flags, anonymous access to protected resources and server-side session revocation (approval-gated), mapped to OWASP WSTG-SESS and ASVS V3. Credentials are never guessed or brute-forced." />
    </>
  );
}
