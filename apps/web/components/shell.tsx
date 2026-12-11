"use client";
import {
  Activity, BadgeCheck, Bell, Bot, Boxes, Building2, Cloud, Database, Eye, FileText, FolderKanban, GitBranch,
  KeyRound, LayoutDashboard, LogOut, MonitorDot, Network, Plug, Radar, ScrollText, Settings, ShieldHalf, Swords, Webhook, Wrench,
} from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import { api, orgPath } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Notification } from "@/lib/types";
import { cn, fmtAgo } from "./ui";

type NavItem = { href: string; label: string; icon: React.ComponentType<{ className?: string }>; perm?: string };

export const NAV: { section: string; items: NavItem[] }[] = [
  { section: "Command", items: [
    { href: "/", label: "Overview", icon: LayoutDashboard },
    { href: "/organizations", label: "Organizations", icon: Building2 },
    { href: "/projects", label: "Projects", icon: FolderKanban },
    { href: "/assets", label: "Assets", icon: Boxes },
    { href: "/operations", label: "Red Team Operations", icon: Swords },
    { href: "/operator", label: "Operator Console", icon: MonitorDot },
    { href: "/agents", label: "AI Agents", icon: Bot },
  ] },
  { section: "Intelligence", items: [
    { href: "/attack-surface", label: "Attack Surface", icon: Radar },
    { href: "/findings", label: "Vulnerabilities", icon: ShieldHalf },
    { href: "/security/authentication", label: "Authentication Security", icon: KeyRound },
    { href: "/security/api", label: "API Security", icon: Webhook },
    { href: "/security/database", label: "Database Security", icon: Database },
    { href: "/security/data-exposure", label: "Data Exposure", icon: Eye },
    { href: "/security/cloud", label: "Cloud Security", icon: Cloud },
    { href: "/attack-graph", label: "Attack Path Graph", icon: GitBranch },
  ] },
  { section: "Evidence & Response", items: [
    { href: "/evidence", label: "Evidence Centre", icon: BadgeCheck, perm: "evidence:read" },
    { href: "/reports", label: "Reports", icon: FileText },
    { href: "/monitoring", label: "Continuous Monitoring", icon: Activity },
    { href: "/remediation", label: "Remediation", icon: Wrench },
  ] },
  { section: "Governance", items: [
    { href: "/audit", label: "Audit Logs", icon: ScrollText, perm: "audit:read" },
    { href: "/integrations", label: "Integrations", icon: Plug },
    { href: "/settings", label: "Platform Settings", icon: Settings },
  ] },
];

function Notifications() {
  const { orgId } = useSession();
  const [open, setOpen] = useState(false);
  const { data, reload } = useApi<Notification[]>(orgPath(orgId, "/notifications"), { poll: 15000 });
  const unread = (data ?? []).filter((n) => !n.read).length;
  return (
    <div className="relative">
      <button onClick={() => setOpen(!open)} className="relative rounded-md p-1.5 text-ink-2 hover:bg-panel-2 hover:text-ink"
        aria-label={`Notifications${unread ? ` (${unread} unread)` : ""}`}>
        <Bell className="h-4 w-4" />
        {unread > 0 && <span className="absolute -right-0.5 -top-0.5 rounded-full bg-accent-strong px-1 text-[9px] font-bold text-white">{unread}</span>}
      </button>
      {open && (
        <div className="absolute right-0 z-40 mt-2 w-80 rounded-lg border border-line-strong bg-panel shadow-2xl">
          <div className="flex items-center justify-between border-b border-line px-3 py-2">
            <span className="text-[12px] font-semibold">Notifications</span>
            <button className="text-[11px] text-accent hover:underline" onClick={async () => {
              await api(orgPath(orgId, "/notifications/read-all"), { method: "POST" }); reload();
            }}>Mark all read</button>
          </div>
          <ul className="max-h-96 overflow-y-auto">
            {(data ?? []).length === 0 && <li className="px-3 py-4 text-[12px] text-ink-3">No notifications.</li>}
            {(data ?? []).map((n) => (
              <li key={n.id} className={cn("border-b border-line/60 px-3 py-2", !n.read && "bg-accent/5")}>
                <Link href={n.link || "#"} onClick={() => setOpen(false)} className="block">
                  <p className="text-[12px] text-ink">{n.title}</p>
                  {n.body && <p className="text-[11px] text-ink-3">{n.body}</p>}
                  <p className="mt-0.5 text-[10.5px] text-ink-3">{fmtAgo(n.created_at)}</p>
                </Link>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const { me, org, can, switchOrg, logout } = useSession();
  const active = (href: string) => (href === "/" ? path === "/" : path === href || path.startsWith(`${href}/`));
  return (
    <div className="flex min-h-screen">
      <aside className="w-60 shrink-0 border-r border-line bg-panel">
       <div className="sticky top-0 flex h-screen flex-col">
        <div className="flex items-center gap-2 border-b border-line px-4 py-3">
          <div className="flex h-7 w-7 items-center justify-center rounded-md bg-gradient-to-br from-red-600 to-red-800">
            <Network className="h-4 w-4 text-white" />
          </div>
          <div>
            <p className="text-[13px] font-bold tracking-wider text-ink">RED TEAM AI</p>
            <p className="text-[10px] uppercase tracking-widest text-ink-3">Authorized assessment</p>
          </div>
        </div>
        <nav className="flex-1 overflow-y-auto px-2 py-2" aria-label="Main">
          {NAV.map((s) => (
            <div key={s.section} className="mb-2">
              <p className="px-2 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-widest text-ink-3">{s.section}</p>
              {s.items.filter((i) => !i.perm || can(i.perm)).map((i) => (
                <Link key={i.href} href={i.href} aria-current={active(i.href) ? "page" : undefined}
                  className={cn("flex items-center gap-2 rounded-md px-2 py-1.5 text-[12.5px]",
                    active(i.href) ? "bg-accent/15 font-medium text-ink" : "text-ink-2 hover:bg-panel-2 hover:text-ink")}>
                  <i.icon className={cn("h-3.5 w-3.5", active(i.href) ? "text-accent" : "text-ink-3")} />
                  {i.label}
                </Link>
              ))}
            </div>
          ))}
        </nav>
       </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-12 items-center justify-between gap-3 border-b border-line bg-bg/90 px-5 backdrop-blur">
          <div className="flex items-center gap-2">
            <Building2 className="h-3.5 w-3.5 text-ink-3" />
            <select aria-label="Organization" value={org.org_id} onChange={(e) => switchOrg(e.target.value)}
              className="rounded-md border border-line bg-panel px-2 py-1 text-[12.5px] text-ink">
              {me.memberships.map((m) => <option key={m.org_id} value={m.org_id}>{m.org_name}</option>)}
            </select>
            <span className="rounded bg-panel-2 px-1.5 py-0.5 text-[10.5px] uppercase tracking-wider text-ink-3">{org.role}</span>
          </div>
          <div className="flex items-center gap-3">
            <Notifications />
            <div className="text-right">
              <p className="text-[12px] text-ink">{me.user.full_name || me.user.email}</p>
              <p className="text-[10.5px] text-ink-3">{me.user.mfa_enabled ? "MFA enabled" : "MFA not enabled"}</p>
            </div>
            <button onClick={logout} className="rounded-md p-1.5 text-ink-2 hover:bg-panel-2 hover:text-ink" aria-label="Sign out">
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </header>
        <main className="min-w-0 flex-1 px-6 py-5">{children}</main>
      </div>
    </div>
  );
}
