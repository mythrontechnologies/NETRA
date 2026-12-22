import { useState } from "react";
import { api, download } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, PageTitle, Pill, Table, useLoad } from "../components/ui";

export default function Notices() {
  const { can } = useAuth();
  const [n, setN] = useState(0);
  const { data, error } = useLoad(() => api("/api/notices"), [n]);
  const [err, setErr] = useState<unknown>(null);
  const [open, setOpen] = useState<any>(null);
  return (
    <>
      <PageTitle>Notices (drafts only)</PageTitle>
      <ErrorBox error={error || err} />
      <Card title="Draft notices under Section 79(3)(b)">
        <p className="mb-2 rounded bg-amber-50 p-2 text-sm text-amber-900">NETRA only prepares drafts. A DIG-level officer who did not draft the notice may record approval; the system never transmits or issues a notice.</p>
        <Table head={["Notice", "Case", "Status", "Created", ""]} rows={(data ?? []).map((x: any) => [`#${x.id}`, `#${x.case_id}`, <Pill tone={x.status === "APPROVED" ? "green" : "amber"}>{x.status}</Pill>, x.created_at,
          <span className="space-x-1"><button className="btn-secondary" onClick={() => setOpen(x)}>Preview</button>
            <button className="btn-secondary" onClick={() => download(`/api/notices/${x.id}/export.docx`, `notice_${x.id}.docx`).catch(setErr)}>DOCX</button>
            <button className="btn-secondary" onClick={() => download(`/api/notices/${x.id}/export.pdf`, `notice_${x.id}.pdf`).catch(setErr)}>PDF</button>
            {can("approve_notice") && x.status !== "APPROVED" && <button className="btn-primary" onClick={async () => { try { await api(`/api/notices/${x.id}/approve`, { method: "POST" }); setN(n + 1); } catch (e) { setErr(e); } }}>Record approval</button>}</span>])} empty="No drafts. Drafts are created from a verified Scam case." />
      </Card>
      {open && <Card title={`Draft #${open.id} preview`} className="mt-3"><pre className="whitespace-pre-wrap text-sm">{open.body}</pre></Card>}
    </>
  );
}
