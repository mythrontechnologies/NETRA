import { useState } from "react";
import { api } from "../api";
import { BlPill, Card, ErrorBox, PageTitle, Pill, Table, useLoad } from "../components/ui";

export default function Blacklist() {
  const [q, setQ] = useState("");
  const { data, error } = useLoad(() => api(`/api/blacklist?q=${encodeURIComponent(q)}`), [q]);
  return (
    <>
      <PageTitle>Blacklist search</PageTitle>
      <ErrorBox error={error} />
      <Card title="Look up a domain, UPI ID or other indicator">
        <input className="input max-w-lg" placeholder="e.g. marina-wealth-kyc-2.test or 9876543210@ybl" value={q} onChange={(e) => setQ(e.target.value.trim())} aria-label="Blacklist lookup" />
        {data?.lookup && <p className="mt-2 text-sm" data-testid="bl-result">Result: <BlPill s={data.lookup.state} /> <span className="text-slate-600">{data.lookup.source}</span></p>}
        <p className="mt-2 text-xs text-slate-500">States: {(data?.states ?? []).join(" · ")}. “Not Found” only means the enabled local sources were searched and had no record; “Unknown” means no source could be searched. Neither is evidence of safety.</p>
      </Card>
      <Card title="Sources" className="mt-3"><Table head={["Source", "Kind", "Enabled", "Note"]} rows={(data?.sources ?? []).map((s: any) => [s.name, s.kind, s.enabled ? "yes" : "no", s.description])} /></Card>
      <Card title="Records" className="mt-3"><Table head={["Type", "Value", "State", "Source", "Reference", "Recorded"]} rows={(data?.records ?? []).map((r: any) => [<Pill tone="blue">{r.indicator_type}</Pill>, r.value, <BlPill s={r.state} />, r.source, r.reference, r.recorded_at])} /></Card>
    </>
  );
}
