"use client";
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { api, ApiError } from "./api";
import type { Me, Membership } from "./types";

interface SessionValue {
  me: Me;
  org: Membership;
  orgId: string;
  can: (perm: string) => boolean;
  switchOrg: (id: string) => void;
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
}

const Ctx = createContext<SessionValue | null>(null);
const ORG_KEY = "rt.org"; // only the selected organization id (not sensitive) is remembered

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const [me, setMe] = useState<Me | null>(null);
  const [orgId, setOrgId] = useState<string>("");

  const refresh = useCallback(async () => {
    try {
      const m = await api<Me>("/api/v1/auth/me");
      setMe(m);
      const saved = typeof window !== "undefined" ? window.localStorage.getItem(ORG_KEY) : null;
      const pick = m.memberships.find((x) => x.org_id === saved) ?? m.memberships[0];
      setOrgId(pick?.org_id ?? "");
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        const next = encodeURIComponent(window.location.pathname);
        router.replace(e.message === "mfa required" ? `/login?mfa=1&next=${next}` : `/login?next=${next}`);
      } else {
        throw e;
      }
    }
  }, [router]);

  useEffect(() => { refresh(); }, [refresh]);

  const value = useMemo<SessionValue | null>(() => {
    if (!me) return null;
    const org = me.memberships.find((m) => m.org_id === orgId) ?? me.memberships[0];
    if (!org) return null;
    return {
      me, org, orgId: org.org_id,
      can: (p: string) => org.permissions.includes(p),
      switchOrg: (id: string) => { window.localStorage.setItem(ORG_KEY, id); setOrgId(id); router.push("/"); },
      refresh,
      logout: async () => {
        await api("/api/v1/auth/logout", { method: "POST" }).catch(() => undefined);
        window.localStorage.removeItem(ORG_KEY);
        router.replace("/login");
      },
    };
  }, [me, orgId, refresh, router]);

  if (!value) {
    return <div className="flex h-screen items-center justify-center text-ink-3">Loading secure session…</div>;
  }
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useSession(): SessionValue {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession outside SessionProvider");
  return v;
}
