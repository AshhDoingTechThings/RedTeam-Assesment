"use client";
import { ShieldCheck, ShieldX } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge, Button, ErrorBox, Mono, fmtBytes, fmtDate } from "@/components/ui";
import { api, orgPath } from "@/lib/api";
import { useAction } from "@/lib/hooks";
import { useSession } from "@/lib/session";
import type { Evidence } from "@/lib/types";

/** Evidence is untrusted target data: rendered as text only, never as HTML. Images are shown from a blob URL. */
export function EvidenceViewer({ ev }: { ev: Evidence }) {
  const { orgId } = useSession();
  const [content, setContent] = useState<string | null>(null);
  const [img, setImg] = useState<string | null>(null);
  const [integrity, setIntegrity] = useState<boolean | null>(null);
  const act = useAction();
  useEffect(() => () => { if (img) URL.revokeObjectURL(img); }, [img]);

  const load = () => act.run(async () => {
    const res = await fetch(orgPath(orgId, `/evidence/${ev.id}/content`), { credentials: "same-origin" });
    if (!res.ok) throw new Error(res.status === 409 ? "Integrity check failed — evidence does not match its recorded hash" : `Failed (${res.status})`);
    if (ev.content_type.startsWith("image/")) {
      setImg(URL.createObjectURL(await res.blob()));
    } else {
      const text = await res.text();
      try { setContent(JSON.stringify(JSON.parse(text), null, 2)); } catch { setContent(text); }
    }
  });
  const verify = () => act.run(async () => {
    const r = await api<{ intact: boolean }>(orgPath(orgId, `/evidence/${ev.id}/verify`));
    setIntegrity(r.intact);
  });

  return (
    <div className="rounded-md border border-line">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-3 py-2">
        <div className="flex flex-wrap items-center gap-2 text-[12px]">
          <Badge tone="blue">{ev.kind.replaceAll("_", " ")}</Badge>
          {ev.redacted && <Badge tone="green">redacted</Badge>}
          <span className="text-ink-3">{ev.tool_name} {ev.tool_version} · {fmtBytes(ev.size_bytes)} · {fmtDate(ev.created_at)}</span>
        </div>
        <div className="flex items-center gap-2">
          {integrity === true && <Badge tone="green"><ShieldCheck className="h-3 w-3" />hash verified</Badge>}
          {integrity === false && <Badge tone="red"><ShieldX className="h-3 w-3" />TAMPERED</Badge>}
          <Button size="sm" variant="ghost" onClick={verify} pending={act.pending}>Verify integrity</Button>
          {!content && !img && <Button size="sm" onClick={load} pending={act.pending}>View redacted evidence</Button>}
        </div>
      </div>
      <div className="px-3 py-2">
        <p className="mb-1 text-[11px] text-ink-3">SHA-256 <Mono>{ev.sha256}</Mono></p>
        {!content && !img && Object.keys(ev.preview ?? {}).length > 0 && (
          <pre className="mono max-h-48 overflow-auto whitespace-pre-wrap break-all rounded bg-bg p-2 text-[11.5px] text-ink-2">{JSON.stringify(ev.preview, null, 2)}</pre>)}
        {content && <pre className="mono max-h-[480px] overflow-auto whitespace-pre-wrap break-all rounded bg-bg p-2 text-[11.5px] text-ink-2">{content}</pre>}
        {/* eslint-disable-next-line @next/next/no-img-element */}
        {img && <img src={img} alt={`Screenshot evidence ${ev.id}`} className="max-h-[480px] rounded border border-line" />}
        <ErrorBox message={act.error} />
      </div>
    </div>
  );
}
