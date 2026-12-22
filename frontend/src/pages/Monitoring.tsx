import { useState } from "react";
import { api, download } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, PageTitle, Pill, Syn, Table, useLoad } from "../components/ui";

export default function Monitoring() {
  const { can } = useAuth();
  const [n, setN] = useState(0);
  const { data, error } = useLoad(() => api("/api/monitoring"), [n]);
  const [url, setUrl] = useState("marina-wealth-kyc.test");
  const [interval, setIv] = useState(3600);
  const [err, setErr] = useState<unknown>(null);
  const [msg, setMsg] = useState("");
  const [snaps, setSnaps] = useState<any[]>([]);
  const run = async (fn: () => Promise<any>) => { setErr(null); try { const r = await fn(); setN((x) => x + 1); return r; } catch (e) { setErr(e); } };
  return (
    <>
      <PageTitle>Periodic monitoring (C9-Lite)</PageTitle>
      <ErrorBox error={error || err} />
      {msg && <p className="mb-2 rounded bg-sky-50 p-2 text-sm" role="status">{msg}</p>}
      {can("monitor_register") && (
        <Card title="Register a site for periodic checks">
          <div className="flex flex-wrap gap-2">
            <input className="input max-w-md" value={url} onChange={(e) => setUrl(e.target.value)} aria-label="URL to monitor" />
            <input className="input w-36" type="number" min={1} value={interval} onChange={(e) => setIv(+e.target.value)} aria-label="Interval seconds" />
            <button className="btn-primary" onClick={() => run(() => api("/api/monitoring", { json: { url, interval_seconds: interval } }))}>Register</button>
          </div>
          <p className="mt-1 text-xs text-slate-500">Interval in seconds (default 1 hour). Monitoring is limited to controlled lab hosts unless an administrator enables public monitoring. Changes raise an alert for human review; nothing is auto-actioned.</p>
        </Card>
      )}
      <Card title="Monitored sites" className="mt-3" right={<span className="space-x-2"><button className="btn-secondary" onClick={() => download("/api/monitoring-export.csv", "monitoring.csv")}>CSV</button><button className="btn-secondary" onClick={() => download("/api/monitoring-export.xlsx", "monitoring.xlsx")}>XLSX</button></span>}>
        <Table head={["Domain", "Active", "Interval s", "Snapshots", "Last state", "Alerts", "Lab variant", "Actions"]}
          rows={(data ?? []).map((c: any) => [c.domain, c.active ? "yes" : "stopped", c.interval_seconds, c.snapshots, c.last_state ?? "—", c.alerts, c.lab_variant ? <span>{c.lab_variant} <Syn /></span> : "—",
            <span className="space-x-1">
              {can("monitor_register") && <button className="btn-secondary" onClick={async () => { const r = await run(() => api(`/api/monitoring/${c.id}/run`, { method: "POST" })); if (r) setMsg(r.alert ? `Change detected: ${r.alert.summary}` : "Snapshot taken; no material change."); }}>Run now</button>}
              {can("lab_control") && c.lab_variant && <button className="btn-secondary" onClick={() => run(() => api("/api/lab/variant", { json: { host: c.domain, variant: c.lab_variant === 1 ? 2 : 1 } }))}>Switch lab variant</button>}
              <button className="btn-secondary" onClick={async () => setSnaps(await api(`/api/monitoring/${c.id}/snapshots`))}>History</button>
              {can("monitor_register") && c.active && <button className="btn-secondary" onClick={() => run(() => api(`/api/monitoring/${c.id}/stop`, { method: "POST" }))}>Stop</button>}
            </span>])} empty="No monitored sites." />
      </Card>
      {snaps.length > 0 && <Card title="Snapshots" className="mt-3"><Table head={["Taken", "Availability", "Status", "Text hash", "Evidence"]} rows={snaps.map((s) => [s.taken_at, <Pill tone={s.availability_state === "OK_CONTENT" ? "green" : "amber"}>{s.availability_state}</Pill>, s.http_status ?? "—", <code className="text-xs">{(s.text_sha256 || "").slice(0, 12)}</code>, s.evidence_id ? <a className="text-sky-700 underline" href={`/api/evidence/${s.evidence_id}/content`} target="_blank" rel="noreferrer">E{s.evidence_id}</a> : "—"])} /></Card>}
    </>
  );
}
