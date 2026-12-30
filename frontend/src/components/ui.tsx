import { useEffect, useState, type ReactNode } from "react";
import { ApiError } from "../api";

const TONE: Record<string, string> = {
  red: "bg-[#9B1C1C] text-white border-[#9B1C1C]", amber: "bg-[#7A4A00] text-white border-[#7A4A00]",
  green: "bg-[#2F5E34] text-white border-[#2F5E34]", blue: "bg-sky-100 text-sky-800 border-sky-200",
  slate: "bg-slate-100 text-slate-700 border-slate-300", purple: "bg-violet-100 text-violet-800 border-violet-200",
};
export function Pill({ children, tone = "slate", title }: { children: ReactNode; tone?: keyof typeof TONE; title?: string }) {
  return <span title={title} className={`inline-block whitespace-nowrap rounded border px-1.5 py-0.5 text-xs font-medium ${TONE[tone]}`}>{children}</span>;
}

export const levelTone = (l?: string) => ({ Critical: "red", High: "red", Medium: "amber", Low: "green" } as Record<string, string>)[l || ""] || "slate";
export const domainTone = (s?: string) => ({ Blacklisted: "red", "Previously Reported": "amber", "Under Monitoring": "blue", "Previously Actioned": "purple", "Whitelisted or Benign": "green", New: "slate" } as Record<string, string>)[s || ""] || "slate";
export const blTone = (s?: string) => ({ "Confirmed Blacklisted": "red", Reported: "amber", Suspected: "amber", "Not Found": "green", Unknown: "slate" } as Record<string, string>)[s || ""] || "slate";

export const LevelPill = ({ level }: { level?: string }) => <Pill tone={levelTone(level) as any}>{level && <span aria-hidden="true">{level === "Low" ? "● " : "▲ "}</span>}{level ?? "—"}</Pill>;
export const DomainPill = ({ s }: { s?: string }) => <Pill tone={domainTone(s) as any} title="Domain intelligence status">{s ?? "—"}</Pill>;
export const BlPill = ({ s }: { s?: string }) => <Pill tone={blTone(s) as any} title="Blacklist status (an intelligence indicator, not a verdict)">{s ?? "—"}</Pill>;
export const NA = ({ v }: { v: unknown }) => (v === null || v === undefined || v === "NOT ASSESSED" ? <Pill tone="slate" title="Information unavailable; not treated as zero risk">NOT ASSESSED</Pill> : <>{String(v)}</>);

export function Card({ title, right, children, className = "" }: { title?: ReactNode; right?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      {title && <div className="card-h flex items-center justify-between"><span>{title}</span>{right}</div>}
      <div className="p-3">{children}</div>
    </section>
  );
}

export function Kv({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(6rem,10rem)_1fr] gap-x-3 gap-y-1 text-sm">
      {rows.map(([k, v]) => (<div key={k} className="contents"><dt className="text-slate-500">{k}</dt><dd className="break-words">{v ?? "—"}</dd></div>))}
    </dl>
  );
}

export function Table({ head, rows, empty = "No records." }: { head: string[]; rows: ReactNode[][]; empty?: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left">
        <thead className="border-b border-slate-200"><tr>{head.map((h) => <th key={h} className="th">{h}</th>)}</tr></thead>
        <tbody className="divide-y divide-slate-100">
          {rows.length === 0 && <tr><td colSpan={head.length} className="td text-slate-500">{empty}</td></tr>}
          {rows.map((r, i) => <tr key={i} className="hover:bg-slate-50">{r.map((c, j) => <td key={j} className="td">{c}</td>)}</tr>)}
        </tbody>
      </table>
    </div>
  );
}

/** Prev/Next controls. Without a total, a full page means there may be more. */
export function Pager({ page, size, count, total, onPage }: { page: number; size: number; count: number; total?: number; onPage: (p: number) => void }) {
  const last = total === undefined ? count < size : page * size >= total;
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2 text-sm">
      <button className="btn-secondary" disabled={page <= 1} onClick={() => onPage(page - 1)}>Prev</button>
      <span>Page {page}{total === undefined ? "" : ` · ${total} total`}</span>
      <button className="btn-secondary" disabled={last} onClick={() => onPage(page + 1)}>Next</button>
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  const m = error instanceof ApiError ? `${error.status}: ${error.message}` : String(error);
  return <div role="alert" className="mb-2 rounded border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800">{m}</div>;
}

export function useLoad<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [n, setN] = useState(0);
  useEffect(() => {
    let live = true;
    setLoading(true);
    fn().then((d) => live && (setData(d), setError(null))).catch((e) => live && setError(e)).finally(() => live && setLoading(false));
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, n]);
  return { data, error, loading, reload: () => setN((x) => x + 1) };
}

export const Spinner = ({ label = "Loading…" }: { label?: string }) => <div className="p-4 text-sm text-slate-500" role="status">{label}</div>;
export const PageTitle = ({ children, right }: { children: ReactNode; right?: ReactNode }) => (
  <div className="mb-3 flex flex-wrap items-center justify-between gap-2"><h1 className="text-lg font-semibold text-navy-900">{children}</h1>{right}</div>
);
export const EvLink = ({ id }: { id?: number | null }) => id ? <a className="text-sky-700 underline" href={`/api/evidence/${id}/content`} target="_blank" rel="noreferrer">E{id}</a> : <span className="text-slate-400">—</span>;
export const Syn = () => <Pill tone="purple" title="Fictional demonstration record">SYNTHETIC</Pill>;

export function ScoreBar({ label, value, hint }: { label: string; value: number | string | null | undefined; hint?: string }) {
  const num = typeof value === "number" ? value : null;
  return (
    <div className="mb-1.5" title={hint}>
      <div className="flex justify-between text-xs"><span className="text-slate-600">{label}</span><span className="font-medium">{num === null ? <NA v={value} /> : num.toFixed(1)}</span></div>
      <div className="h-1.5 rounded bg-slate-200">{num !== null && <div className="h-1.5 rounded bg-navy-700" style={{ width: `${Math.min(100, num)}%` }} />}</div>
    </div>
  );
}

export function AiModeBanner({ mode, model }: { mode?: string | null; model?: string }) {
  const tone = mode === "LOCAL MODEL ACTIVE" ? "green" : mode === "MODEL UNAVAILABLE" ? "red" : "amber";
  return <span data-testid="ai-mode"><Pill tone={tone as any} title={model ? `Model: ${model}` : undefined}>AI: {mode ?? "NOT RUN"}</Pill></span>;
}

export function Highlight({ text, spans }: { text: string; spans: { start: number; end: number; title: string; llm?: boolean }[] }) {
  const sorted = [...spans].sort((a, b) => a.start - b.start);
  const parts: ReactNode[] = [];
  let pos = 0;
  sorted.forEach((s, i) => {
    if (s.start < pos) return;
    parts.push(text.slice(pos, s.start));
    parts.push(<mark key={i} title={s.title} className={s.llm ? "bg-violet-200" : "bg-amber-200"}>{text.slice(s.start, s.end)}</mark>);
    pos = s.end;
  });
  parts.push(text.slice(pos));
  return <p className="whitespace-pre-wrap break-words text-sm leading-relaxed">{parts}</p>;  // React escapes text: no HTML injection
}
