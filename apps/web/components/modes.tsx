"use client";
import { Eye, ShieldCheck } from "lucide-react";
import { Badge, Button, Card, CardBody, cn } from "@/components/ui";
import type { AuthorizationScope, KnowledgeMode } from "@/lib/types";
import { KNOWLEDGE_LABEL, SCOPE_LABEL } from "@/lib/types";

/** Policy facts served by GET /api/v1/catalog/modes (the same values the server enforces). */
export interface ModeCatalog {
  scopes: { key: AuthorizationScope; label: string }[];
  knowledge_modes: { key: KnowledgeMode; label: string }[];
  category_min_knowledge: Record<string, KnowledgeMode>;
  external_discovery: {
    acknowledgement: string; categories: string[]; excluded_paths: string[]; asset_types: string[];
    rate_limit_rps: number; request_budget: number; max_concurrency: number; validity_hours: number;
    daily_limit_per_org: number; hourly_limit_per_target: number;
  };
}

export const KNOWLEDGE_RANK: Record<KnowledgeMode, number> = { black_box: 0, grey_box: 1, white_box: 2 };

/** Both axes, always shown together: authorization (what may be done) and knowledge (what the agents are given). */
export function ModeBadges({ scope, knowledge, className }: { scope?: AuthorizationScope | null; knowledge?: KnowledgeMode | null; className?: string }) {
  const s = scope ?? "authorized_adversarial";
  const k = knowledge ?? "black_box";
  return (
    <span className={cn("inline-flex flex-wrap items-center gap-1", className)}>
      <Badge tone={s === "external_discovery" ? "blue" : "violet"} title="Authorization mode">{SCOPE_LABEL[s]}</Badge>
      <Badge tone={k === "black_box" ? "neutral" : k === "grey_box" ? "amber" : "orange"} title="Knowledge mode">{KNOWLEDGE_LABEL[k]}</Badge>
    </span>
  );
}

/** Mode badge pair for records stamped with the legacy assessment_mode only (findings, tasks, reports). */
export function RecordModeBadges({ mode, knowledge }: { mode?: string | null; knowledge?: KnowledgeMode | null }) {
  return <ModeBadges scope={mode === "external_black_box" ? "external_discovery" : "authorized_adversarial"} knowledge={knowledge} />;
}

function Line({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-[10.5px] font-semibold uppercase tracking-wider text-ink-3">{label}</p>
      <p className="text-[12.5px] text-ink">{value}</p>
    </div>
  );
}

/** The two entry points to a new assessment. Text is fixed by the product specification. */
export function ModeCards({ onExternal, onAuthorized, canExternal, canAuthorized }: {
  onExternal: () => void; onAuthorized: () => void; canExternal: boolean; canAuthorized: boolean;
}) {
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <Card className="flex flex-col">
        <CardBody className="flex flex-1 flex-col gap-4">
          <div className="flex items-center gap-2">
            <Eye className="h-5 w-5 text-blue-300" aria-hidden />
            <div>
              <h2 className="text-[15px] font-semibold tracking-wide text-ink">EXTERNAL BLACK BOX</h2>
              <p className="text-[12.5px] text-ink-2">Public Attack Surface Intelligence</p>
            </div>
          </div>
          <Line label="Access" value="No ownership verification." />
          <Line label="Testing" value="Passive and non-invasive." />
          <ul className="list-disc space-y-0.5 pl-4 text-[11.5px] text-ink-3">
            <li>Public, unauthenticated observation of one web or API target</li>
            <li>No credentials, no exploitation, no sensitive-path probing</li>
            <li>Results are indicators until the owner authorizes validation</li>
          </ul>
          <div className="mt-auto">
            <Button variant="primary" disabled={!canExternal} onClick={onExternal}>Start Black Box Assessment.</Button>
            {!canExternal && <p className="mt-1.5 text-[11px] text-ink-3">Your role cannot launch External Discovery assessments.</p>}
          </div>
        </CardBody>
      </Card>
      <Card className="flex flex-col">
        <CardBody className="flex flex-1 flex-col gap-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-violet-300" aria-hidden />
            <div>
              <h2 className="text-[15px] font-semibold tracking-wide text-ink">AUTHORIZED FULL RED TEAM</h2>
              <p className="text-[12.5px] text-ink-2">Deep Application Security Assessment.</p>
            </div>
          </div>
          <Line label="Access" value="Ownership verification or documented authorization." />
          <Line label="Testing" value="Authorized controlled assessment." />
          <ul className="list-disc space-y-0.5 pl-4 text-[11.5px] text-ink-3">
            <li>Active testing inside a signed authorization and scope policy</li>
            <li>Black, Grey or White Box: choose what the agents are given</li>
            <li>Intrusive techniques pause for explicit human approval</li>
          </ul>
          <div className="mt-auto">
            <Button variant="primary" disabled={!canAuthorized} onClick={onAuthorized}>Configure Full Assessment.</Button>
            {!canAuthorized && <p className="mt-1.5 text-[11px] text-ink-3">Your role cannot launch authorized assessments.</p>}
          </div>
        </CardBody>
      </Card>
    </div>
  );
}

const KNOWLEDGE_HELP: Record<KnowledgeMode, string> = {
  black_box: "No internal knowledge. Agents test from the outside, like an external attacker, but every technique the authorization permits stays available.",
  grey_box: "Limited internal knowledge: test identities for authenticated, authorization and data-exposure testing.",
  white_box: "Full internal knowledge: source repositories, database and cloud configuration integrations in addition to identities.",
};

export function KnowledgeSelector({ value, onChange }: { value: KnowledgeMode; onChange: (k: KnowledgeMode) => void }) {
  return (
    <div role="radiogroup" aria-label="Knowledge mode" className="grid gap-2 md:grid-cols-3">
      {(Object.keys(KNOWLEDGE_LABEL) as KnowledgeMode[]).map((k) => (
        <button key={k} type="button" role="radio" aria-checked={value === k} onClick={() => onChange(k)}
          className={cn("rounded-md border px-3 py-2.5 text-left transition-colors",
            value === k ? "border-accent bg-accent/10" : "border-line hover:bg-panel-2")}>
          <p className="text-[13px] font-medium text-ink">{KNOWLEDGE_LABEL[k]}</p>
          <p className="mt-0.5 text-[11.5px] text-ink-2">{KNOWLEDGE_HELP[k]}</p>
        </button>))}
    </div>
  );
}
