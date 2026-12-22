import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { BlPill, Card, DomainPill, ErrorBox, Kv, NA, PageTitle, Pill, Spinner, Syn, Table, useLoad } from "../components/ui";

export default function Domains() {
  const { id } = useParams();
  return id ? <DomainDetail id={id} /> : <DomainList />;
}

function DomainList() {
  const [q, setQ] = useState("");
  const [st, setSt] = useState("");
  const { data, error } = useLoad(() => api(`/api/domains?q=${encodeURIComponent(q)}&status=${encodeURIComponent(st)}`), [q, st]);
  return (
    <>
      <PageTitle right={<div className="flex gap-2"><select className="input" aria-label="Domain status filter" value={st} onChange={(e) => setSt(e.target.value)}><option value="">All six states</option>{(data?.states ?? []).map((s: string) => <option key={s}>{s}</option>)}</select>
        <input className="input w-56" placeholder="Search domain" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search domains" /></div>}>Domain intelligence</PageTitle>
      <ErrorBox error={error} />
      <div className="card p-2"><Table head={["Domain", "Domain status", "Blacklist status", "Blacklist source", "First seen", ""]}
        rows={(data?.items ?? []).map((d: any) => [<Link className="text-sky-700 underline" to={`/domains/${d.id}`}>{d.name}</Link>, <DomainPill s={d.status} />, <BlPill s={d.blacklist_status} />, d.blacklist_source, d.first_seen, d.is_synthetic ? <Syn /> : ""])} /></div>
    </>
  );
}

function DomainDetail({ id }: { id: string }) {
  const { can } = useAuth();
  const { data: d, error, reload } = useLoad(() => api(`/api/domains/${id}`), [id]);
  const [st, setSt] = useState("Whitelisted or Benign");
  const [reason, setReason] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const states = useLoad(() => api("/api/domains"), []);
  if (!d) return error ? <ErrorBox error={error} /> : <Spinner />;
  const dom = d.domain;
  const set = async () => { try { await api(`/api/domains/${id}/status`, { json: { status: st, reason } }); setReason(""); reload(); } catch (e) { setErr(e); } };
  return (
    <>
      <PageTitle>{dom.name} {dom.is_synthetic && <Syn />}</PageTitle>
      <ErrorBox error={error || err} />
      <div className="grid gap-3 lg:grid-cols-2">
        <Card title="Intelligence status (two separate fields)">
          <Kv rows={[["Domain status", <DomainPill s={dom.status} />], ["Blacklist status", <BlPill s={dom.blacklist_status} />], ["Blacklist source", dom.blacklist_source], ["Checked", dom.blacklist_checked_at],
            ["Registered domain", dom.registered_domain], ["Age (days)", <NA v={d.age_days} />]]} />
          {can("set_domain_status") && (
            <div className="mt-3 flex flex-wrap gap-2"><select className="input w-56" value={st} onChange={(e) => setSt(e.target.value)} aria-label="New domain status">{(states.data?.states ?? []).map((s: string) => <option key={s}>{s}</option>)}</select>
              <input className="input w-64" placeholder="Reason (required)" value={reason} onChange={(e) => setReason(e.target.value)} /><button className="btn-primary" onClick={set}>Set status</button></div>
          )}
        </Card>
        <Card title="Status history (supporting records)"><Table head={["When", "Field", "From → To", "Reason", "By"]} rows={d.history.map((h: any) => [h.created_at, h.field, `${h.old_value ?? "—"} → ${h.new_value}`, h.reason, h.actor])} /></Card>
        <Card title="Enrichment (source · method · time · freshness · connector status)">
          <Table head={["Kind", "Data", "Source", "Retrieved", "Status"]} rows={d.enrichment.map((e: any) => [e.kind, <code className="break-all text-xs">{e.connector_status === "OK" ? JSON.stringify(e.data) : "NOT ASSESSED"}</code>, `${e.source} / ${e.method}`, `${e.retrieved_at} (${e.freshness})`, <Pill tone={e.connector_status === "OK" ? "green" : "slate"}>{e.connector_status}</Pill>])} />
        </Card>
        <Card title="Technical correlations (not proof of common ownership)"><Table head={["Relation", "Entity", "Also seen with"]} rows={d.correlation.map((e: any) => [e.relation, `${e.kind}: ${e.value}`, e.shared_with.join(", ") || "—"])} /></Card>
        <Card title="Captures"><Table head={["Capture", "URL", "Access state", "At"]} rows={d.captures.map((c: any) => [`#${c.id}`, c.url, c.access_state, c.captured_at])} /></Card>
      </div>
    </>
  );
}
