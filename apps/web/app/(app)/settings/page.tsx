"use client";
import { useState } from "react";
import { MODE_TONE } from "@/components/project/scope";
import { Badge, Button, Card, CardBody, CardHeader, ErrorBox, Field, Input, KV, Mono, Notice, PageHeader, Table, Td, Th, Tr } from "@/components/ui";
import { api } from "@/lib/api";
import { useAction, useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Category } from "@/lib/types";

function MfaCard() {
  const { me, refresh } = useSession();
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [code, setCode] = useState("");
  const act = useAction();
  if (me.user.mfa_enabled) return <Notice tone="green">Multi-factor authentication is enabled for your account.</Notice>;
  return (
    <div className="space-y-3">
      <Notice tone="amber">MFA is not enabled. Enable it — owners and admins approve intrusive tests and sign authorizations.</Notice>
      {!setup ? <Button variant="primary" pending={act.pending} onClick={() => act.run(async () => setSetup(await api("/api/v1/auth/mfa/setup", { method: "POST" })))}>Set up authenticator</Button> : (
        <form className="space-y-2" onSubmit={(e) => { e.preventDefault(); act.run(async () => { await api("/api/v1/auth/mfa/enable", { body: { code } }); setSetup(null); await refresh(); }); }}>
          <p className="text-[12px] text-ink-2">Add this key to your authenticator app (or open the otpauth link on your device), then enter the current code.</p>
          <KV items={[["Secret key", <Mono key="s">{setup.secret}</Mono>], ["otpauth URI", <a key="u" className="break-all text-accent" href={setup.otpauth_uri}>{setup.otpauth_uri}</a>]]} />
          <Field label="Code"><Input inputMode="numeric" maxLength={6} pattern="[0-9]{6}" required value={code} onChange={(e) => setCode(e.target.value)} /></Field>
          <Button variant="primary" pending={act.pending}>Enable MFA</Button>
        </form>
      )}
      <ErrorBox message={act.error} />
    </div>
  );
}

export default function SettingsPage() {
  const { me, org } = useSession();
  const cats = useApi<Category[]>("/api/v1/catalog/categories");
  return (
    <>
      <PageHeader title="Platform Settings" subtitle="Account security, your permissions and the platform's safety model." />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card><CardHeader title="Account" />
          <CardBody className="space-y-4">
            <KV items={[["Name", me.user.full_name], ["Email", me.user.email], ["Organization", org.org_name], ["Role", org.role]]} />
            <MfaCard />
          </CardBody>
        </Card>
        <Card><CardHeader title="Your permissions" subtitle={`Granted by the ${org.role} role`} />
          <CardBody><div className="flex flex-wrap gap-1">{org.permissions.map((p) => <Badge key={p}>{p}</Badge>)}</div></CardBody>
        </Card>
      </div>
      <Card className="mt-4"><CardHeader title="Safety guarantees" />
        <CardBody>
          <ul className="list-disc space-y-1 pl-5 text-[12.5px] text-ink-2">
            <li>Testing requires verified ownership and a signed, time-boxed authorization; scope is never expanded automatically.</li>
            <li>Loopback, private, link-local and cloud-metadata addresses are blocked unless covered by an owner-approved private-network integration (metadata is always blocked). DNS answers are pinned per request and every redirect is re-checked.</li>
            <li>AI agents only propose typed tasks; a policy engine authorizes each one, and intrusive tests wait for human approval. Agents never receive credentials or shell access.</li>
            <li>Target responses are untrusted data. They reach the model fenced and redacted, and model output is validated and checked for credential material before use.</li>
            <li>Rate limits honour 429/Retry-After with adaptive backoff; request budgets and emergency stop apply to every assessment.</li>
            <li>Exposure is proven with synthetic canaries only; no customer data is extracted.</li>
          </ul>
        </CardBody>
      </Card>
      <Card className="mt-4"><CardHeader title="Test category catalog" subtitle="Mapped to OWASP WSTG, ASVS and API Security Top 10" />
        <Table>
          <thead><tr><Th>Category</Th><Th>Mode</Th><Th>Targets</Th><Th>References</Th></tr></thead>
          <tbody>{(cats.data ?? []).map((c) => (
            <Tr key={c.key}><Td><p className="text-ink">{c.label}</p><p className="text-[11.5px] text-ink-3">{c.description}</p></Td>
              <Td><Badge tone={MODE_TONE[c.mode]}>{c.mode.replace("_", " ")}</Badge></Td>
              <Td className="text-[11.5px]">{c.target_types.join(", ")}</Td><Td className="text-[11px] text-ink-3">{c.references.join(", ")}</Td></Tr>))}
          </tbody>
        </Table>
      </Card>
    </>
  );
}
