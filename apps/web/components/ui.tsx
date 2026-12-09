"use client";
// Hand-written shadcn-style primitives (Tailwind + cva), tuned for a dense dark SOC interface.
import { cva, type VariantProps } from "class-variance-authority";
import { clsx, type ClassValue } from "clsx";
import { AlertTriangle, CheckCircle2, CircleDashed, Loader2, ShieldAlert, ShieldCheck, ShieldQuestion, X } from "lucide-react";
import { forwardRef, useEffect } from "react";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-1.5 rounded-md text-[12.5px] font-medium transition-colors disabled:pointer-events-none disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
  {
    variants: {
      variant: {
        primary: "bg-accent-strong text-white hover:bg-accent",
        secondary: "border border-line-strong bg-panel-2 text-ink hover:bg-line",
        ghost: "text-ink-2 hover:bg-panel-2 hover:text-ink",
        danger: "bg-red-700/90 text-white hover:bg-red-600",
        success: "bg-emerald-700 text-white hover:bg-emerald-600",
      },
      size: { sm: "h-7 px-2.5", md: "h-8 px-3", lg: "h-9 px-4 text-[13px]" },
    },
    defaultVariants: { variant: "secondary", size: "md" },
  },
);

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof buttonVariants> {
  pending?: boolean;
}
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { className, variant, size, pending, children, disabled, ...props }, ref) {
  return (
    <button ref={ref} className={cn(buttonVariants({ variant, size }), className)} disabled={disabled || pending} {...props}>
      {pending && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />}
      {children}
    </button>
  );
});

export function Card({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("rounded-lg border border-line bg-panel", className)} {...p} />;
}
export function CardHeader({ title, subtitle, actions, className }: {
  title: React.ReactNode; subtitle?: React.ReactNode; actions?: React.ReactNode; className?: string;
}) {
  return (
    <div className={cn("flex items-start justify-between gap-3 border-b border-line px-4 py-2.5", className)}>
      <div className="min-w-0">
        <h3 className="text-[12.5px] font-semibold tracking-wide text-ink">{title}</h3>
        {subtitle && <p className="mt-0.5 text-[11.5px] text-ink-3">{subtitle}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}
export function CardBody({ className, ...p }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("p-4", className)} {...p} />;
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-lg font-semibold tracking-tight text-ink">{title}</h1>
        {subtitle && <p className="mt-0.5 max-w-3xl text-[12.5px] text-ink-3">{subtitle}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

const inputCls =
  "h-8 w-full rounded-md border border-line-strong bg-bg px-2.5 text-[12.5px] text-ink placeholder:text-ink-3 focus:border-accent focus:outline-none disabled:opacity-60";
export const Input = forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(function Input(
  { className, ...p }, ref) {
  return <input ref={ref} className={cn(inputCls, className)} {...p} />;
});
export const Textarea = forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(
  function Textarea({ className, ...p }, ref) {
    return <textarea ref={ref} className={cn(inputCls, "h-auto min-h-16 py-1.5", className)} {...p} />;
  });
export function Select({ className, children, ...p }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return <select className={cn(inputCls, "pr-6", className)} {...p}>{children}</select>;
}
export function Field({ label, hint, children, className }: {
  label: string; hint?: React.ReactNode; children: React.ReactNode; className?: string;
}) {
  return (
    <label className={cn("block", className)}>
      <span className="mb-1 block text-[11.5px] font-medium text-ink-2">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[11px] text-ink-3">{hint}</span>}
    </label>
  );
}
export function Checkbox({ label, checked, onChange, disabled, description }: {
  label: React.ReactNode; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean; description?: React.ReactNode;
}) {
  return (
    <label className={cn("flex cursor-pointer items-start gap-2", disabled && "cursor-not-allowed opacity-50")}>
      <input type="checkbox" className="mt-0.5 h-3.5 w-3.5 accent-accent" checked={checked} disabled={disabled}
        onChange={(e) => onChange(e.target.checked)} />
      <span>
        <span className="text-[12.5px] text-ink">{label}</span>
        {description && <span className="block text-[11px] text-ink-3">{description}</span>}
      </span>
    </label>
  );
}

const badgeVariants = cva("inline-flex items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-[11px] font-medium ring-1 ring-inset", {
  variants: {
    tone: {
      neutral: "bg-slate-500/10 text-ink-2 ring-slate-500/25",
      blue: "bg-blue-500/10 text-blue-300 ring-blue-500/30",
      green: "bg-emerald-500/10 text-emerald-300 ring-emerald-500/30",
      amber: "bg-amber-500/10 text-amber-300 ring-amber-500/30",
      orange: "bg-orange-500/10 text-orange-300 ring-orange-500/30",
      red: "bg-red-500/10 text-red-300 ring-red-500/30",
      violet: "bg-violet-500/10 text-violet-300 ring-violet-500/30",
    },
  },
  defaultVariants: { tone: "neutral" },
});
export type Tone = NonNullable<VariantProps<typeof badgeVariants>["tone"]>;
export function Badge({ tone, className, ...p }: React.HTMLAttributes<HTMLSpanElement> & { tone?: Tone }) {
  return <span className={cn(badgeVariants({ tone }), className)} {...p} />;
}

const SEV: Record<string, Tone> = { critical: "red", high: "orange", medium: "amber", low: "blue", info: "neutral" };
export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge tone={SEV[severity] ?? "neutral"} className="uppercase tracking-wide">{severity}</Badge>;
}

// Verification is never colour alone: icon + label.
export function VerificationBadge({ value }: { value: string }) {
  const map: Record<string, [Tone, React.ReactNode, string]> = {
    confirmed: ["red", <ShieldAlert key="i" className="h-3 w-3" />, "Confirmed"],
    validated: ["orange", <ShieldCheck key="i" className="h-3 w-3" />, "Validated"],
    suspected: ["amber", <ShieldQuestion key="i" className="h-3 w-3" />, "Suspected"],
    unverified: ["neutral", <CircleDashed key="i" className="h-3 w-3" />, "Unverified"],
  };
  const [tone, icon, label] = map[value] ?? ["neutral", null, value];
  return <Badge tone={tone}>{icon}{label}</Badge>;
}

const STATUS: Record<string, Tone> = {
  completed: "green", succeeded: "green", verified: "green", approved: "green", fixed: "green", active: "green",
  ready: "green", enabled: "green", tested_passed: "green",
  running: "blue", queued: "blue", planning: "blue", in_progress: "blue", in_remediation: "blue", proposed: "blue",
  awaiting_approval: "amber", pending: "amber", partial: "amber", partially_tested: "amber", ready_for_retest: "violet",
  open: "orange", tested_findings: "orange",
  failed: "red", blocked: "red", rejected: "red", revoked: "red", cancelled: "neutral", skipped: "neutral",
  not_tested: "neutral", not_installed: "neutral", expired: "neutral", accepted_risk: "neutral", false_positive: "neutral",
};
export function StatusBadge({ status, label }: { status: string; label?: string }) {
  return <Badge tone={STATUS[status] ?? "neutral"}>{label ?? status.replaceAll("_", " ")}</Badge>;
}

export function Spinner({ label }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 py-6 text-ink-3">
      <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> {label ?? "Loading…"}
    </div>
  );
}
export function ErrorBox({ message }: { message?: string | null }) {
  if (!message) return null;
  return (
    <div role="alert" className="flex items-start gap-2 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-[12.5px] text-red-200">
      <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden /> <span>{message}</span>
    </div>
  );
}
export function Notice({ children, tone = "blue" }: { children: React.ReactNode; tone?: "blue" | "amber" | "green" }) {
  const cls = {
    blue: "border-blue-500/30 bg-blue-500/10 text-blue-100",
    amber: "border-amber-500/30 bg-amber-500/10 text-amber-100",
    green: "border-emerald-500/30 bg-emerald-500/10 text-emerald-100",
  }[tone];
  const Icon = tone === "green" ? CheckCircle2 : AlertTriangle;
  return (
    <div className={cn("flex items-start gap-2 rounded-md border px-3 py-2 text-[12.5px]", cls)}>
      <Icon className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden /> <div>{children}</div>
    </div>
  );
}
export function Empty({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="rounded-md border border-dashed border-line-strong px-4 py-8 text-center">
      <p className="text-[12.5px] font-medium text-ink-2">{title}</p>
      {children && <div className="mt-1 text-[12px] text-ink-3">{children}</div>}
    </div>
  );
}

export function Table({ className, ...p }: React.TableHTMLAttributes<HTMLTableElement>) {
  return (
    <div className="overflow-x-auto">
      <table className={cn("w-full border-collapse text-left text-[12.5px]", className)} {...p} />
    </div>
  );
}
export function Th({ className, ...p }: React.ThHTMLAttributes<HTMLTableCellElement>) {
  return <th className={cn("border-b border-line px-3 py-2 text-[11px] font-medium uppercase tracking-wider text-ink-3", className)} {...p} />;
}
export function Td({ className, ...p }: React.TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={cn("border-b border-line/60 px-3 py-2 align-top text-ink-2", className)} {...p} />;
}
export function Tr({ className, ...p }: React.HTMLAttributes<HTMLTableRowElement>) {
  return <tr className={cn("hover:bg-panel-2/60", className)} {...p} />;
}

export function Stat({ label, value, hint, tone }: { label: string; value: React.ReactNode; hint?: React.ReactNode; tone?: "red" | "amber" | "green" | "blue" }) {
  const color = { red: "text-red-300", amber: "text-amber-300", green: "text-emerald-300", blue: "text-blue-300" }[tone ?? "blue"];
  return (
    <Card className="px-4 py-3">
      <p className="text-[11px] font-medium uppercase tracking-wider text-ink-3">{label}</p>
      <p className={cn("mt-1 text-2xl font-semibold tabular-nums", tone ? color : "text-ink")}>{value}</p>
      {hint && <p className="mt-0.5 text-[11px] text-ink-3">{hint}</p>}
    </Card>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { key: T; label: React.ReactNode }[]; value: T; onChange: (k: T) => void }) {
  return (
    <div role="tablist" className="mb-3 flex gap-1 border-b border-line">
      {tabs.map((t) => (
        <button key={t.key} role="tab" aria-selected={value === t.key} onClick={() => onChange(t.key)}
          className={cn("-mb-px border-b-2 px-3 py-1.5 text-[12.5px] font-medium",
            value === t.key ? "border-accent text-ink" : "border-transparent text-ink-3 hover:text-ink-2")}>
          {t.label}
        </button>
      ))}
    </div>
  );
}

export function Modal({ open, onClose, title, children, wide }: {
  open: boolean; onClose: () => void; title: string; children: React.ReactNode; wide?: boolean;
}) {
  useEffect(() => {
    if (!open) return;
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-6" onMouseDown={onClose}>
      <div role="dialog" aria-modal="true" aria-label={title} onMouseDown={(e) => e.stopPropagation()}
        className={cn("mt-10 w-full rounded-lg border border-line-strong bg-panel shadow-2xl", wide ? "max-w-3xl" : "max-w-lg")}>
        <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
          <h2 className="text-[13px] font-semibold">{title}</h2>
          <button onClick={onClose} className="text-ink-3 hover:text-ink" aria-label="Close"><X className="h-4 w-4" /></button>
        </div>
        <div className="p-4">{children}</div>
      </div>
    </div>
  );
}

export function KV({ items }: { items: [string, React.ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[140px_1fr] gap-x-3 gap-y-1.5 text-[12.5px]">
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-ink-3">{k}</dt>
          <dd className="min-w-0 break-words text-ink-2">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Mono({ children, className }: { children: React.ReactNode; className?: string }) {
  return <span className={cn("mono text-[11.5px] text-ink-2", className)}>{children}</span>;
}

export const fmtDate = (s?: string | null) => (s ? new Date(s).toLocaleString() : "—");
export const fmtAgo = (s?: string | null) => {
  if (!s) return "—";
  const d = (Date.now() - new Date(s).getTime()) / 1000;
  if (d < 60) return `${Math.max(0, Math.floor(d))}s ago`;
  if (d < 3600) return `${Math.floor(d / 60)}m ago`;
  if (d < 86400) return `${Math.floor(d / 3600)}h ago`;
  return `${Math.floor(d / 86400)}d ago`;
};
export const fmtBytes = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
