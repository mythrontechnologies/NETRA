import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { AiModeBanner, BlPill, Card, DomainPill, ErrorBox, Highlight, Kv, PageTitle, Pill, Spinner, Syn, Table, useLoad } from "../components/ui";

export default function ComplaintDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const { can } = useAuth();
  const { data: d, error, loading, reload } = useLoad(() => api(`/api/complaints/${id}`), [id]);
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState("");
  if (loading) return <Spinner />;
  if (!d) return <ErrorBox error={error} />;
  const c = d.complaint;
  const spansFor = (f: string) => d.indicators.filter((i: any) => i.source_field === f).map((i: any) => ({ start: i.span_start, end: i.span_end, llm: i.method === "LLM", title: `${i.type}: ${i.normalized_value} (${i.method}, conf ${i.confidence})` }));
  const inspect = async (url: string) => {
    setBusy(url); setErr(null);
    try { const r = await api("/api/investigations", { json: { url, complaint_id: c.id } }); nav(`/cases/${r.case_id}`); } catch (e) { setErr(e); } finally { setBusy(""); }
  };
  const rerun = async () => { setBusy("x"); try { await api(`/api/complaints/${id}/extract`, { method: "POST" }); reload(); } catch (e) { setErr(e); } finally { setBusy(""); } };
  const llm = d.llm;
  return (
    <>
      <PageTitle right={<div className="flex gap-2"><AiModeBanner mode={d.ai_mode} model={llm?.model} />{can("extract") && <button className="btn-secondary" disabled={!!busy} onClick={rerun}>Re-run extraction (deterministic + local model)</button>}</div>}>
        Complaint {c.complaint_ref} {c.is_synthetic && <Syn />}
      </PageTitle>
      <ErrorBox error={err} />
      <div className="grid gap-3 lg:grid-cols-2">
        <Card title="Original record (preserved verbatim)">
          <Kv rows={[["Category", c.category], ["Import", `#${c.import_id} row ${c.row_number}`]]} />
          <h3 className="mt-3 text-xs font-semibold text-slate-500">CRIME ADDITIONAL INFORMATION — highlights: <mark className="bg-amber-200">deterministic</mark> <mark className="bg-violet-200">local model</mark></h3>
          <Highlight text={c.narrative} spans={spansFor("narrative")} />
          {c.suspect_details && (<><h3 className="mt-3 text-xs font-semibold text-slate-500">SUSPECT DETAILS</h3><Highlight text={c.suspect_details} spans={spansFor("suspect_details")} /></>)}
        </Card>
        <Card title={`Extracted indicators (${d.indicators.length}) — each linked to its source span`}>
          <Table head={["Type", "Normalised value", "Method", "Source", "Intel", "Review"]}
            rows={d.indicators.map((i: any) => [<Pill tone="blue">{i.type}</Pill>, <code className="break-all text-xs">{i.normalized_value}</code>,
              <Pill tone={i.method === "LLM" ? "purple" : "slate"} title={i.uncertainty}>{i.method} {i.confidence}</Pill>, `${i.source_field}[${i.span_start}:${i.span_end}]`,
              <span className="space-x-1">{i.domain_status && <DomainPill s={i.domain_status} />}{(i.blacklist_status) && <BlPill s={i.blacklist_status} />}</span>, i.needs_review ? <Pill tone="amber">needs review</Pill> : ""])} />
          <div className="mt-2 space-x-2">
            {can("inspect") && d.indicators.filter((i: any) => i.type === "URL" || i.type === "DOMAIN").slice(0, 6).map((i: any) => {
              const url = i.type === "URL" ? i.normalized_value : `http://${i.normalized_value}/`;
              return <button key={i.id} className="btn-secondary" disabled={!!busy} onClick={() => inspect(url)}>{busy === url ? "Inspecting…" : `Inspect ${i.normalized_value.replace(/^https?:\/\//, "").slice(0, 40)}`}</button>;
            })}
          </div>
        </Card>
      </div>
      <Card title="Local model contribution (proposal only — cannot set status, scores or actions)" className="mt-3">
        {!llm ? <p className="text-sm text-slate-500">Local model not run for this complaint.</p> : (
          <>
            <Kv rows={[["Mode", llm.mode], ["Model", llm.model], ["Latency", `${llm.latency_ms} ms`], ["Accepted entities", llm.accepted_count], ["Rejected (unsupported by source)", llm.rejected.length],
              ["Suggested categories", (llm.suggested_categories || []).join(", ") || "—"], ["Explanation", llm.explanation || "—"], ["Error", llm.error || "—"],
              ["Injection text detected", (llm.injection_flags || []).length ? <Pill tone="red">{llm.injection_flags.join("; ")}</Pill> : "none"]]} />
            {llm.rejected.length > 0 && <Table head={["Rejected reason", "Item"]} rows={llm.rejected.map((r: any) => [r.reason, <code className="text-xs">{JSON.stringify(r.item)}</code>])} />}
          </>
        )}
      </Card>
    </>
  );
}
