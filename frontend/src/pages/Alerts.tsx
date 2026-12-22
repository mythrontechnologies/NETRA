import { useState } from "react";
import { api } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, EvLink, PageTitle, Pill, Table, useLoad } from "../components/ui";

export default function Alerts() {
  const { can } = useAuth();
  const [n, setN] = useState(0);
  const { data, error } = useLoad(() => api("/api/monitoring-alerts"), [n]);
  const [err, setErr] = useState<unknown>(null);
  return (
    <>
      <PageTitle>Monitoring alerts</PageTitle>
      <ErrorBox error={error || err} />
      <Card title="Detected changes (for human review — never auto-actioned)">
        <Table head={["Raised", "Domain", "Change", "Detail", "Before", "After", "Status", ""]}
          rows={(data ?? []).map((a: any) => [a.created_at, a.domain, <Pill tone="amber">{a.change_type}</Pill>, <span className="text-xs">{a.summary}</span>, <EvLink id={a.before_evidence_id} />, <EvLink id={a.after_evidence_id} />, a.acknowledged ? "acknowledged" : <Pill tone="red">new</Pill>,
            can("review") && !a.acknowledged ? <button className="btn-secondary" onClick={async () => { try { await api(`/api/monitoring-alerts/${a.id}/ack`, { method: "POST" }); setN(n + 1); } catch (e) { setErr(e); } }}>Acknowledge</button> : ""])} empty="No alerts." />
      </Card>
    </>
  );
}
