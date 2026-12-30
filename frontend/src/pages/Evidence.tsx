import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api, download } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, EvLink, PageTitle, Pager, Pill, Table, useLoad } from "../components/ui";

export default function Evidence() {
  const { can } = useAuth();
  const [sp] = useSearchParams();
  const [cap, setCap] = useState(sp.get("capture") || "");
  const q = cap ? `?capture_id=${cap}` : "";
  const [page, setPage] = useState(1);
  const ev = useLoad(() => api(`/api/evidence?page=${page}${cap ? `&capture_id=${cap}` : ""}`), [cap, page]);
  const log = useLoad(() => api(`/api/evidence/custody/log${q}`), [cap]);
  const [ver, setVer] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  const verify = async () => { try { setVer(await api(`/api/evidence/verify/${cap}`, { method: "POST" })); log.reload?.(); } catch (e) { setErr(e); } };
  return (
    <>
      <PageTitle>Evidence vault</PageTitle>
      <ErrorBox error={ev.error || err} />
      <Card title="Filter and verify">
        <div className="flex flex-wrap gap-2">
          <input className="input w-40" placeholder="Capture ID" value={cap} onChange={(e) => { setCap(e.target.value.replace(/\D/g, "")); setPage(1); }} aria-label="Capture ID" />
          <button className="btn-primary" disabled={!cap} onClick={verify}>Verify integrity</button>
          {can("evidence_export") && <button className="btn-secondary" disabled={!cap} onClick={() => download(`/api/evidence/export/${cap}`, `netra_evidence_${cap}.zip`).catch(setErr)}>Export evidence package (ZIP)</button>}
        </div>
        {ver && <div className="mt-2 text-sm" data-testid="verify-result">Artefacts: {ver.all_ok ? <Pill tone="green">all hashes match</Pill> : <Pill tone="red">MISMATCH</Pill>} · Custody chain: {ver.custody_chain.ok ? <Pill tone="green">intact</Pill> : <Pill tone="red">broken</Pill>}</div>}
        <p className="mt-2 text-xs text-slate-500">Evidence is stored by SHA-256, never modified, and displayed as inert text (captured HTML is never rendered or executed).</p>
      </Card>
      <Card title="Artefacts" className="mt-3">
        <Table head={["ID", "Kind", "SHA-256", "Size", "Captured", "View"]} rows={(ev.data ?? []).map((a: any) => [a.id, a.kind, <code className="text-xs">{a.sha256.slice(0, 20)}…</code>, a.size_bytes, a.created_at, <EvLink id={a.id} />])} />
        <Pager page={page} size={100} count={ev.data?.length ?? 0} onPage={setPage} />
      </Card>
      <Card title={`Chain of custody ${log.data ? (log.data.chain.ok ? "· chain intact" : "· CHAIN BROKEN") : ""}`} className="mt-3">
        <Table head={["#", "Evidence", "Event", "Actor", "At", "Hash"]} rows={(log.data?.events ?? []).slice(0, 100).map((e: any) => [e.id, e.evidence_id ?? "—", e.event, e.actor, e.created_at, <code className="text-xs">{(e.entry_hash || "").slice(0, 12)}</code>])} />
      </Card>
    </>
  );
}
