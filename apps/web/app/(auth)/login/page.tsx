"use client";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { Button, Card, ErrorBox, Field, Input } from "@/components/ui";
import { api } from "@/lib/api";
import { useAction } from "@/lib/hooks";
import type { Me } from "@/lib/types";

function safeNext(n: string | null) {
  return n && n.startsWith("/") && !n.startsWith("//") ? n : "/";
}

function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [mfa, setMfa] = useState(params.get("mfa") === "1");
  const { pending, error, run } = useAction();
  const next = safeNext(params.get("next"));

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    run(async () => {
      if (!mfa) {
        const me = await api<Me>("/api/v1/auth/login", { body: { email, password } });
        if (me.mfa_pending) { setMfa(true); return; }
      } else {
        await api<Me>("/api/v1/auth/mfa/verify", { body: { code } });
      }
      router.replace(next);
    });
  };

  return (
    <Card className="p-5">
      <h1 className="mb-4 text-[15px] font-semibold">{mfa ? "Two-factor verification" : "Sign in"}</h1>
      <form onSubmit={submit} className="space-y-3">
        {!mfa ? (
          <>
            <Field label="Work email"><Input type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} /></Field>
            <Field label="Password"><Input type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></Field>
          </>
        ) : (
          <Field label="Authenticator code" hint="Enter the 6-digit code from your authenticator app.">
            <Input inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required autoFocus value={code} onChange={(e) => setCode(e.target.value)} />
          </Field>
        )}
        <ErrorBox message={error} />
        <Button type="submit" variant="primary" className="w-full" pending={pending}>{mfa ? "Verify" : "Sign in"}</Button>
      </form>
      {!mfa && <p className="mt-4 text-center text-[12px] text-ink-3">New organization? <Link className="text-accent hover:underline" href="/register">Create an account</Link></p>}
    </Card>
  );
}

export default function LoginPage() {
  return <Suspense><LoginForm /></Suspense>;
}
