import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { Card, DomainPill, ErrorBox, LevelPill, NA, PageTitle, Pager, Pill, Syn, Table, useLoad } from "../components/ui";

export default function Cases() {
  const { can } = useAuth();
  const nav = useNavigate();
  const [url, setUrl] = useState("marina-wealth-kyc.test");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [page, setPage] = useState(1);
  const { data, error } = useLoad(() => api(`/api/cases?page=${page}`), [busy, page]);
  const lab = useLoad(() => api("/api/lab/sites"), []);
  const go = async () => { setBusy(true); setErr(null); try { const r = await api("/api/investigations", { json: { url } }); nav(`/cases/${r.case_id}`); } catch (e) { setErr(e); } finally { setBusy(false); } };
  return (
    <>
      <PageTitle>Investigations</PageTitle>
      <ErrorBox error={error || err} />
      {can("inspect") && (
        <Card title="Inspect a website in the isolated browser">
          <div className="flex gap-2"><input className="input max-w-xl" value={url} onChange={(e) => setUrl(e.target.value)} aria-label="URL to inspect" list="labsites" />
            <datalist id="labsites">{(lab.data ?? []).map((s: any) => <option key={s.host} value={s.host} />)}</datalist>
            <button className="btn-primary" disabled={busy} onClick={go}>{busy ? "Inspecting…" : "Inspect"}</button></div>
          <p className="mt-1 text-xs text-slate-500">Read-only. No form is submitted, no CAPTCHA/login is bypassed, private and internal addresses are refused. Synthetic lab hosts: {(lab.data ?? []).map((s: any) => s.host).join(", ")}.</p>
        </Card>
      )}
      <Card title="Cases" className="mt-3">
        <Table head={["Case", "Domain", "Access state", "Domain status", "Priority", "Level", "Status", "Verification", "Recommended", ""]}
          rows={(data ?? []).map((c: any) => [<Link className="text-sky-700 underline" to={`/cases/${c.case_id}`}>#{c.case_id}</Link>, c.domain, c.access_state, <DomainPill s={c.domain_status} />, <NA v={c.priority} />, <LevelPill level={c.level} />, c.status, c.human_verification, c.action_recommended, c.synthetic ? <Syn /> : ""])} />
        <Pager page={page} size={50} count={data?.length ?? 0} onPage={setPage} />
      </Card>
    </>
  );
}
