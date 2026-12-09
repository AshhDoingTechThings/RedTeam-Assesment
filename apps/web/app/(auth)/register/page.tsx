"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button, Card, ErrorBox, Field, Input } from "@/components/ui";
import { api } from "@/lib/api";
import { useAction } from "@/lib/hooks";

export default function RegisterPage() {
  const router = useRouter();
  const [f, setF] = useState({ full_name: "", email: "", organization_name: "", password: "" });
  const { pending, error, run } = useAction();
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <Card className="p-5">
      <h1 className="mb-4 text-[15px] font-semibold">Create your organization</h1>
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); run(async () => { await api("/api/v1/auth/register", { body: f }); router.replace("/projects"); }); }}>
        <Field label="Full name"><Input required value={f.full_name} onChange={set("full_name")} /></Field>
        <Field label="Work email"><Input type="email" autoComplete="username" required value={f.email} onChange={set("email")} /></Field>
        <Field label="Organization"><Input required minLength={2} value={f.organization_name} onChange={set("organization_name")} /></Field>
        <Field label="Password" hint="At least 12 characters mixing three of: lowercase, uppercase, digits, symbols.">
          <Input type="password" autoComplete="new-password" required minLength={12} value={f.password} onChange={set("password")} />
        </Field>
        <ErrorBox message={error} />
        <Button type="submit" variant="primary" className="w-full" pending={pending}>Create account</Button>
      </form>
      <p className="mt-4 text-center text-[12px] text-ink-3">Already registered? <Link className="text-accent hover:underline" href="/login">Sign in</Link></p>
    </Card>
  );
}
