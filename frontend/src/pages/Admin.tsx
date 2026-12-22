import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, PageTitle, Pill, Table, useLoad } from "../components/ui";

export default function Admin() {
  const { can } = useAuth();
  const [n, setN] = useState(0);
  const users = useLoad(() => (can("admin_users") ? api("/api/admin/users") : Promise.resolve(null)), [n]);
  const conns = useLoad(() => api("/api/admin/connectors"), [n]);
  const w = useLoad(() => api("/api/admin/weights"), [n]);
  const audit = useLoad(() => (can("read_audit") ? api("/api/admin/audit") : Promise.resolve(null)), [n]);
  const ai = useLoad(() => api("/api/ai/status"), []);
  const [err, setErr] = useState<unknown>(null);
  const [msg, setMsg] = useState("");
  const [nu, setNu] = useState({ username: "", display_name: "", role: "L1_ANALYST", password: "" });
  const act = async (f: () => Promise<any>, ok?: string) => { setErr(null); try { const r = await f(); if (ok) setMsg(ok); setN((x) => x + 1); return r; } catch (e) { setErr(e); } };
  return (
    <>
      <PageTitle>Administration</PageTitle>
      <ErrorBox error={err || users.error} />
      {msg && <p className="mb-2 rounded bg-sky-50 p-2 text-sm" role="status">{msg}</p>}
      <Card title="Local AI model status">
        {ai.data ? <p className="text-sm">Mode: <Pill tone={ai.data.mode === "LOCAL MODEL ACTIVE" ? "green" : "amber"}>{ai.data.mode}</Pill> {ai.data.model} · {ai.data.detail}</p> : "…"}
        <p className="mt-1 text-xs text-slate-500">Complaint text is only ever sent to a local endpoint. Without a model, deterministic extraction continues and the UI says so.</p>
      </Card>
      {users.data && <Card title="Users and roles" className="mt-3">
        <Table head={["User", "Name", "Role", "Active", ""]} rows={users.data.items.map((u: any) => [u.username, u.display_name, u.role, u.is_active ? "yes" : "no",
          <button className="btn-secondary" onClick={() => act(() => api(`/api/admin/users/${u.id}`, { method: "PATCH", json: { is_active: !u.is_active } }))}>{u.is_active ? "Deactivate" : "Activate"}</button>])} />
        <div className="mt-2 flex flex-wrap gap-2">
          <input className="input w-36" placeholder="username" value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} aria-label="New username" />
          <input className="input w-44" placeholder="display name" value={nu.display_name} onChange={(e) => setNu({ ...nu, display_name: e.target.value })} aria-label="Display name" />
          <select className="input w-40" value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })} aria-label="Role">{Object.keys(users.data.roles).map((r) => <option key={r}>{r}</option>)}</select>
          <input className="input w-44" type="password" placeholder="password (10+ chars)" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} aria-label="New password" />
          <button className="btn-primary" onClick={() => act(() => api("/api/admin/users", { json: nu }), "User created")}>Add user</button>
        </div>
      </Card>}
      <Card title="Connectors (institutional connectors stay DISABLED without a written authorisation reference)" className="mt-3">
        <Table head={["Connector", "Kind", "Status", "Authorisation ref", ""]} rows={(conns.data ?? []).map((c: any) => [c.name, c.kind, <Pill tone={c.enabled ? "green" : "slate"}>{c.status}</Pill>, c.authorisation_ref || "—",
          can("admin_connectors") && <button className="btn-secondary" onClick={() => act(() => api(`/api/admin/connectors/${c.id}`, { method: "PUT", json: { enabled: !c.enabled, authorisation_ref: c.authorisation_ref || "" } }))}>{c.enabled ? "Disable" : "Enable"}</button>])} />
      </Card>
      <Card title="Scoring weights (expert priors, uncalibrated; every change is audited)" className="mt-3">
        <p className="mb-1 text-xs text-slate-500">{w.data?.note}</p>
        <Table head={["Key", "Value"]} rows={(w.data?.items ?? []).map((x: any) => [x.key, can("admin_weights") ? <input className="input w-24" type="number" step="0.01" min={0} max={1} defaultValue={x.value} aria-label={`Weight ${x.key}`} onBlur={(e) => { if (+e.target.value !== x.value) act(() => api(`/api/admin/weights/${x.key}`, { method: "PUT", json: { value: +e.target.value } }), "Weight updated"); }} /> : x.value])} />
      </Card>
      {can("reset_demo") && <Card title="Synthetic demo data" className="mt-3">
        <button className="btn-danger" onClick={() => { if (window.confirm("Reset the demo database? Only allowed when no real data exists.")) act(async () => { const r = await api("/api/admin/demo/seed", { method: "POST" }); setMsg(`${r.note} Imported ${r.imported}.`); }); }}>Reset and reseed synthetic demo</button>
        <button className="btn-secondary ml-2" onClick={() => act(async () => { const r = await api("/api/admin/demo/inspect-lab", { method: "POST" }); setMsg(`Inspected ${r.length} lab sites.`); })}>Pre-inspect lab sites</button>
      </Card>}
      {audit.data && <Card title={`Audit log ${audit.data.chain.ok ? "· hash chain intact" : "· CHAIN BROKEN"}`} className="mt-3">
        <Table head={["#", "When", "Actor", "Action", "Target"]} rows={audit.data.items.slice(0, 80).map((a: any) => [a.id, a.created_at, a.actor, a.action, a.target])} />
      </Card>}
    </>
  );
}
