import { useState } from "react";
import { api } from "../api";
import { BlPill, ErrorBox, PageTitle, Pager, Pill, Table, useLoad } from "../components/ui";

const TYPES = ["", "URL", "DOMAIN", "UPI", "PHONE", "EMAIL", "INSTAGRAM", "TELEGRAM", "FACEBOOK", "WHATSAPP", "PAYMENT_URL", "IFSC", "BRAND", "ALIAS"];
export default function Indicators() {
  const [type, setType] = useState("");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);
  const { data, error } = useLoad(() => api(`/api/indicators?type=${type}&q=${encodeURIComponent(q)}&page=${page}`), [type, q, page]);
  return (
    <>
      <PageTitle right={<div className="flex gap-2"><select className="input" value={type} onChange={(e) => { setType(e.target.value); setPage(1); }} aria-label="Indicator type">{TYPES.map((t) => <option key={t} value={t}>{t || "All types"}</option>)}</select>
        <input className="input w-56" placeholder="Search value" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} aria-label="Search indicators" /></div>}>Indicator intelligence</PageTitle>
      <ErrorBox error={error} />
      <div className="card p-2"><Table head={["Type", "Value", "Complaints", "Mentions", "Blacklist", "Source"]}
        rows={(data?.items ?? []).map((i: any) => [<Pill tone="blue">{i.type}</Pill>, <code className="break-all text-xs">{i.value}</code>, i.complaints, i.mentions, <BlPill s={i.blacklist_status} />, i.blacklist_source])} />
        <Pager page={page} size={50} count={data?.items.length ?? 0} total={data?.total ?? 0} onPage={setPage} />
        <p className="mt-2 text-xs text-slate-500">Repeated indicators across complaints are leads for officers, not findings. A blacklist match is an intelligence indicator, not a verdict.</p></div>
    </>
  );
}
