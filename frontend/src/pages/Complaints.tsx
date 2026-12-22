import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { ErrorBox, PageTitle, Pill, Syn, Table, useLoad } from "../components/ui";

export default function Complaints() {
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const { data, error } = useLoad(() => api(`/api/complaints?q=${encodeURIComponent(q)}&page=${page}`), [q, page]);
  return (
    <>
      <PageTitle right={<input className="input w-64" placeholder="Search ID, text, category" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} aria-label="Search complaints" />}>Complaints</PageTitle>
      <ErrorBox error={error} />
      <div className="card p-2">
        <Table head={["Complaint ID", "Category", "Narrative", "Indicators", "Extraction", ""]}
          rows={(data?.items ?? []).map((c: any) => [<Link className="text-sky-700 underline" to={`/complaints/${c.id}`}>{c.complaint_ref}</Link>, c.category, <span className="text-slate-600">{c.narrative_preview}…</span>, c.indicator_count, c.extraction_state, c.is_synthetic ? <Syn /> : <Pill>real</Pill>])} />
        <div className="mt-2 flex items-center gap-2 text-sm"><button className="btn-secondary" disabled={page <= 1} onClick={() => setPage(page - 1)}>Prev</button>
          <span>Page {page} · {data?.total ?? 0} complaints</span><button className="btn-secondary" disabled={(data?.items.length ?? 0) < 25} onClick={() => setPage(page + 1)}>Next</button></div>
      </div>
    </>
  );
}
