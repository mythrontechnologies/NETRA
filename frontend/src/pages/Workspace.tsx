import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, download } from "../api";
import { useAuth } from "../auth";
import { BlPill, Card, DomainPill, ErrorBox, EvLink, Highlight, Kv, LevelPill, NA, PageTitle, Pill, ScoreBar, Spinner, Syn, Table, useLoad } from "../components/ui";

const REPORTS = ["investigation_summary", "website_intelligence", "payment_intelligence", "evidence_manifest", "change_monitoring"];

export default function Workspace() {
  const { id, tab } = useParams();
  const { data: d, error, loading, reload } = useLoad(() => api(`/api/cases/${id}`), [id]);
  const [err, setErr] = useState<unknown>(null);
  if (loading) return <Spinner label="Loading investigation…" />;
  if (!d) return <ErrorBox error={error} />;
  const D = d.dossier;
  return (
    <>
      <PageTitle right={<div className="flex gap-1 text-sm">
        {[["", "Workspace"], ["forensics", "Forensic analysis"], ["risk", "Risk assessment"], ["reports", "Reports"]].map(([t, l]) => (
          <Link key={t} to={`/cases/${id}${t ? "/" + t : ""}`} className={`rounded px-2 py-1 ${(tab || "") === t ? "bg-navy-800 text-white" : "bg-white text-ink border border-slate-300"}`}>{l}</Link>))}
      </div>}>
        Investigation #{D.case_id} — {D.domain} {D.synthetic && <Syn />}
      </PageTitle>
      <ErrorBox error={err} />
      {tab === "forensics" ? <Forensics d={d} /> : tab === "risk" ? <Risk d={d} /> : tab === "reports" ? <Reports d={d} reload={reload} setErr={setErr} /> :
        <div className="grid gap-3 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.5fr)_minmax(0,1.1fr)]">
          <Left d={d} /><Centre d={d} /><Right d={d} reload={reload} setErr={setErr} />
        </div>}
    </>
  );
}

function Left({ d }: { d: any }) {
  const c = d.complaint;
  const spans = (f: string) => d.indicators.filter((i: any) => i.source_field === f).map((i: any) => ({ start: i.span_start, end: i.span_end, llm: i.method === "LLM", title: `${i.type} ${i.normalized_value}` }));
  return (
    <div className="space-y-3">
      <Card title="Complaint">
        {c ? <><Kv rows={[["Complaint ID", <Link className="text-sky-700 underline" to={`/complaints/${c.id}`}>{c.complaint_ref}</Link>], ["Category", c.category]]} />
          <h3 className="mt-2 text-xs font-semibold text-slate-500">ORIGINAL SOURCE NARRATIVE</h3><Highlight text={c.narrative} spans={spans("narrative")} /></> :
          <p className="text-sm text-slate-500">This website was inspected directly and is not linked to a complaint.</p>}
      </Card>
      <Card title={`Extracted indicators (${d.indicators.length})`}>
        <Table head={["Type", "Value", "How"]} rows={d.indicators.slice(0, 40).map((i: any) => [i.type, <code className="break-all text-xs">{i.normalized_value}</code>, <Pill tone={i.method === "LLM" ? "purple" : "slate"}>{i.method}</Pill>])} />
      </Card>
    </div>
  );
}

function Centre({ d }: { d: any }) {
  const D = d.dossier, cap = d.capture;
  return (
    <div className="space-y-3">
      <Card title="Website overview — direct observation">
        <Kv rows={[["Original URL", cap.original_url], ["Final URL", cap.final_url], ["HTTP status", cap.http_status ?? "—"], ["Access state", <Pill tone={cap.access_state === "OK_CONTENT" ? "green" : "amber"} title={cap.access_detail}>{cap.access_state}</Pill>],
          ["Detail", cap.access_detail || "—"], ["Title", cap.title], ["Captured", cap.captured_at], ["Redirects", cap.redirect_chain.map((h: any) => `${h.status ?? "x"} ${h.url}`).join("  →  ")]]} />
        {D.coverage?.access_state && D.coverage.access_state !== "OK_CONTENT" && <p className="mt-2 rounded bg-amber-50 p-2 text-sm text-amber-900">Content could not be fully assessed ({D.coverage.access_state}). This is recorded as NOT ASSESSED, never as safe.</p>}
        {d.capture.screenshot_evidence_id ? <figure className="mt-3"><img alt="Captured screenshot" className="max-h-96 w-full rounded border object-contain object-top" src={`/api/evidence/${d.capture.screenshot_evidence_id}/content`} /><figcaption className="text-xs text-slate-500">Screenshot evidence <EvLink id={d.capture.screenshot_evidence_id} /></figcaption></figure> : <p className="mt-2 text-sm text-slate-500">No screenshot (page not rendered).</p>}
      </Card>
      <Card title="Domain intelligence">
        <Kv rows={[["Domain status", <DomainPill s={D.domain_status} />], ["Blacklist status", <BlPill s={D.blacklist_status} />], ["Blacklist source", `${D.blacklist_source.source} ${D.blacklist_source.checked_at ?? ""}`],
          ["Domain age (days)", <NA v={D.domain_age_days} />], ["IPs", Array.isArray(D.hosting_ip.ips) ? D.hosting_ip.ips.join(", ") : <NA v={D.hosting_ip.ips} />], ["ASN", <NA v={D.hosting_ip.asn} />], ["Hosting", <NA v={D.hosting_ip.provider} />]]} />
        <Table head={["Item", "Source", "Status"]} rows={d.enrichment.map((e: any) => [e.kind, `${e.source}`, <Pill tone={e.connector_status === "OK" ? "green" : "slate"}>{e.connector_status}</Pill>])} />
      </Card>
      <Card title="Payment methods (publicly displayed only — nothing is paid, scanned with a payment app or looked up)">
        <Table head={["Mode", "Identifier", "Gateway", "Gateway domain", "Beneficiary", "How detected", "Conf."]}
          rows={d.payment_methods.map((m: any) => [m.mode, <code className="break-all text-xs">{m.identifier || "—"}</code>, m.gateway, m.gateway_domain, m.beneficiary, m.detection_method, m.confidence])} empty="No payment mechanism observed." />
        <p className="mt-2 text-sm">Illegal/Unauthorised gateway indicator: <Pill tone={D.illegal_unauthorised_gateway_indicator === "Yes" ? "red" : D.illegal_unauthorised_gateway_indicator === "No" ? "green" : "amber"}>{D.illegal_unauthorised_gateway_indicator}</Pill> <span className="text-xs text-slate-500">{D.gateway_indicator_reason}</span></p>
      </Card>
      <Card title="Website analysis (observations by class)">
        <Table head={["Class", "Observation"]} rows={d.findings.slice(0, 40).map((f: any) => [<Pill tone={f.observation_class === "DIRECT" ? "green" : f.observation_class === "STATIC_CODE" ? "blue" : "amber"}>{f.observation_class}</Pill>, f.description])} empty="No findings." />
        <p className="mt-1 text-xs text-slate-500">DIRECT = seen on the page · STATIC_CODE = read from script (not proof of runtime behaviour) · DERIVED / TECHNICAL_CORRELATION = computed similarity, not ownership.</p>
      </Card>
      <Card title="Correlation (technical links only)">
        <Table head={["Relation", "Entity", "Shared with"]} rows={d.correlation.map((e: any) => [e.relation, `${e.kind}: ${e.value}`, e.shared_with.length ? e.shared_with.join(", ") : "—"])} />
      </Card>
    </div>
  );
}

function Right({ d, reload, setErr }: { d: any; reload: () => void; setErr: (e: unknown) => void }) {
  const { can, user } = useAuth();
  const D = d.dossier;
  const [reason, setReason] = useState("EVIDENCE_SUPPORTS");
  const [remarks, setRemarks] = useState("");
  const codes = useLoad(() => api("/api/review/reason-codes"), []);
  const act = async (path: string, body: object = {}) => { try { await api(`/api/cases/${D.case_id}/${path}`, { json: { reason_code: reason, remarks, ...body } }); setRemarks(""); reload(); } catch (e) { setErr(e); } };
  const item = async (type: string, id: number, action: string, new_value?: string) => { try { await api(`/api/cases/${D.case_id}/review`, { json: { target_type: type, target_id: id, action, reason_code: reason, remarks, new_value } }); reload(); } catch (e) { setErr(e); } };
  const contribs = d.risk.contributions as any[];
  return (
    <div className="space-y-3">
      <Card title="Criticality · Evidence · Reason">
        <div className="mb-2 flex items-end gap-3"><div className="text-4xl font-semibold text-navy-900" data-testid="priority">{typeof D.investigation_priority === "number" ? D.investigation_priority.toFixed(1) : <NA v={D.investigation_priority} />}</div><LevelPill level={D.overall_risk_level} />
          <span className="text-xs text-slate-500">Investigation-priority score (0–100). Not a probability of fraud or guilt. Weights are uncalibrated expert priors.</span></div>
        {Object.entries(D.dimension_scores).map(([k, v]) => <ScoreBar key={k} label={k} value={v as any} />)}
        {D.floors_applied.length > 0 && <p className="mt-1 text-xs text-amber-800">Escalation floor(s): {D.floors_applied.map((f: any) => `${f.floor} (${f.rule})`).join("; ")}</p>}
        <Kv rows={[["Applicable criteria", D.applicable_criteria], ["Triggered", D.triggered_criteria], ["Red-flag %", <NA v={D.red_flag_percentage} />], ["Payment risk score", <NA v={D.payment_risk_score} />],
          ["Detector confidence", "per indicator, shown beside each reason"], ["Classification confidence", D.classification_confidence], ["Human-verified decision", `${D.human_verification} (${D.case_status})`]]} />
      </Card>
      <Card title="Evidence-linked reasons">
        <ul className="space-y-1.5 text-sm">
          {contribs.filter((c) => c.counted).sort((a, b) => b.contribution - a.contribution).slice(0, 12).map((c) => (
            <li key={c.id}><b>{c.description}</b> <Pill tone={c.tier === "DIRECT" ? "green" : "amber"}>{c.tier}</Pill> w {c.original_weight}→{c.effective_weight} · conf {c.detector_confidence} · +{c.contribution} pts · <EvLink id={c.evidence_id} /><div className="text-xs text-slate-600">{c.reason}</div></li>))}
        </ul>
        <Link className="mt-2 inline-block text-sm text-sky-700 underline" to={`/cases/${D.case_id}/risk`}>Full calculation →</Link>
      </Card>
      <Card title={`Payment red flags — ${D.triggered_criteria}/${D.applicable_criteria} applicable criteria triggered`}>
        <ul className="space-y-1 text-sm">
          {d.red_flags.map((f: any) => (
            <li key={f.id} className={f.state === "TRIGGERED" ? "" : "text-slate-500"}>
              <Pill tone={f.state === "TRIGGERED" ? "red" : f.state === "NOT_TRIGGERED" ? "green" : "slate"}>{f.state.replace("_", " ")}</Pill> #{f.flag_no} {f.name} <span className="text-xs">(w {f.weight})</span>
              {f.human_state !== "PENDING" && <Pill tone="blue">{f.human_state}</Pill>}
              <div className="text-xs">{f.reason}</div>
              {can("review") && f.state === "TRIGGERED" && <span className="space-x-1"><button className="text-xs text-emerald-700 underline" onClick={() => item("red_flag", f.id, "ACCEPT")}>confirm</button><button className="text-xs text-red-700 underline" onClick={() => item("red_flag", f.id, "REJECT")}>reject</button></span>}
            </li>))}
        </ul>
      </Card>
      <Card title="Analysis coverage — what was NOT checked">
        <ul className="list-disc pl-4 text-sm">
          <li>Dimensions not assessed: {D.coverage.dimensions_not_assessed?.join(", ") || "none"}</li>
          {(D.coverage.not_assessed_checks ?? []).map((n: any) => <li key={n.id}>{n.id}: {n.reason}</li>)}
          <li>Stage 2 (not implemented): C12 phishing-kit/JS/APK analysis, CT-feed discovery, OCR of payment images.</li>
        </ul>
      </Card>
      <Card title="Recommended classification (for officer decision)">
        <ul className="text-sm">{d.classifications.map((c: any) => (
          <li key={c.id}>{c.kind === "website_type" ? "Type" : "Fraud"}: <b>{c.label}</b> <Pill tone={c.status === "PROPOSED" ? "amber" : c.status === "CONFIRMED" ? "green" : "slate"} title={c.signal_kinds.join(", ")}>{c.status.replace("_", " ")}</Pill> <span className="text-xs text-slate-500">{c.signal_kinds.join(" + ")}</span>
            {can("review") && c.status !== "CONFIRMED" && <span className="ml-1 space-x-1"><button className="text-xs text-emerald-700 underline" onClick={() => item("classification", c.id, "ACCEPT")}>accept</button><button className="text-xs text-red-700 underline" onClick={() => item("classification", c.id, "REJECT")}>reject</button></span>}</li>))}</ul>
        <p className="mt-1 text-xs text-slate-500">Weak signal = one kind of evidence; proposed = two or more. Only an officer confirms.</p>
      </Card>
      <Card title="Recommended action">
        <p className="text-sm"><Pill tone="blue">{D.action_recommended}</Pill> — advisory only. NETRA never blocks a site or issues a notice automatically.</p>
      </Card>
      <Card title="Human verification">
        <Kv rows={[["Status", D.case_status], ["Review step", D.review_step], ["Verification", D.human_verification]]} />
        <div className="mt-2 grid grid-cols-2 gap-2">
          <select className="input" value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason code">{(codes.data ?? []).map((c: string) => <option key={c}>{c}</option>)}</select>
          <input className="input" placeholder="Reviewer remarks" value={remarks} onChange={(e) => setRemarks(e.target.value)} aria-label="Reviewer remarks" />
        </div>
        <div className="mt-2 flex flex-wrap gap-2">
          {can("confirm_suspicious") && <button className="btn-secondary" onClick={() => act("confirm-suspicious")}>Confirm Suspicious</button>}
          {can("propose_scam") && <button className="btn-secondary" onClick={() => act("propose-scam")}>Propose Scam (needs 2nd officer)</button>}
          {can("verify_scam") && <button className="btn-primary" onClick={() => act("verify-scam")}>Verify Scam (as 2nd officer)</button>}
          {can("verify_scam") && <button className="btn-secondary" onClick={() => act("reject-proposal")}>Reject proposal</button>}
          {can("review") && <button className="btn-secondary" onClick={() => act("further-examination")}>Needs further examination</button>}
          {can("review") && <button className="btn-secondary" onClick={() => act("mark-safe")}>Mark benign / false positive</button>}
          {can("reopen") && <button className="btn-secondary" onClick={() => act("reopen")}>Reopen (supervisor)</button>}
        </div>
        <p className="mt-1 text-xs text-slate-500">Signed in as {user?.username}. An officer cannot verify their own proposal; Scam needs two different officers and two independent evidence types.</p>
        <h4 className="mt-3 text-xs font-semibold text-slate-500">DECISION LOG</h4>
        <Table head={["Action", "Target", "Reason", "Remarks"]} rows={d.reviews.map((r: any) => [r.action, `${r.target_type}${r.target_id ? "#" + r.target_id : ""}`, r.reason_code, r.remarks])} empty="No decisions yet." />
      </Card>
    </div>
  );
}

function Forensics({ d }: { d: any }) {
  const a = d.capture.analysis_summary, cap = d.capture;
  const others = useLoad(() => api("/api/cases"), []);
  const [other, setOther] = useState("");
  const cmp = useLoad(() => (other ? api(`/api/cases/${d.dossier.case_id}/compare/${other}`) : Promise.resolve(null)), [other]);
  return (
    <div className="grid gap-3 lg:grid-cols-2">
      <Card title="Forms and input fields (direct observation)"><Table head={["Action", "Method", "Fields", "Pwd", "Card", "CSRF", "x-origin"]} rows={cap.forms.map((f: any) => [f.action, f.method, f.fields.map((x: any) => x.name || x.type).join(", "), String(f.has_password), String(f.has_card_fields), String(f.has_csrf_token), String(f.cross_origin_action)])} empty="No forms." /></Card>
      <Card title="Visible claims"><Table head={["Claim", "Text"]} rows={cap.claims.map((c: any) => [c.claim, c.text])} empty="No claims matched." /></Card>
      <Card title="Contacts and trackers"><Kv rows={[["Emails", (cap.contacts.emails || []).join(", ")], ["Phones", (cap.contacts.phones || []).join(", ")], ["Socials", (cap.contacts.socials || []).join(", ")], ["Trackers", (a.trackers || []).map((t: any) => `${t.kind}:${t.value}`).join(", ")]]} /></Card>
      <Card title="Fingerprints (hash-level)"><Kv rows={[["HTML SHA-256", <code className="break-all text-xs">{a.html_sha256}</code>], ["Text SHA-256", <code className="break-all text-xs">{a.text_sha256}</code>], ["DOM structure", <code className="break-all text-xs">{a.dom_signature_sha256}</code>], ["CSS class set", <code className="break-all text-xs">{a.css_class_set_sha256}</code>], ["Screenshot dHash", a.screenshot_dhash], ["Form signatures", (a.form_signatures || []).join(", ")], ["Payment interface", a.payment_interface_fingerprint], ["Obfuscation markers", String(a.uses_obfuscation_markers)], ["CAPTCHA widget", String(a.captcha_widget)]]} /></Card>
      <Card title="Scripts (static observations)"><Table head={["Source", "Hash", "Identifiers"]} rows={(a.scripts || []).map((s: any) => [s.src || "(inline)", <code className="text-xs">{(s.inline_sha256 || s.src_sha256 || "").slice(0, 16)}</code>, (s.identifiers || []).slice(0, 6).join(", ")])} empty="No scripts." />
        {(a.static_code_observations || []).map((o: any, i: number) => <p key={i} className="text-xs text-amber-800">{o.match}: {o.note}</p>)}</Card>
      <Card title="Compare with another captured site (technical similarity only)">
        <select className="input mb-2" value={other} onChange={(e) => setOther(e.target.value)} aria-label="Compare with"><option value="">Select case…</option>{(others.data ?? []).filter((c: any) => c.case_id !== d.dossier.case_id).map((c: any) => <option key={c.case_id} value={c.case_id}>#{c.case_id} {c.domain}</option>)}</select>
        {cmp.data && (<><div className="mb-2 grid grid-cols-2 gap-2">{[cmp.data.a, cmp.data.b].map((s: any) => <figure key={s.case_id}>{s.screenshot_evidence_id && <img alt={`Screenshot of ${s.url}`} className="max-h-48 w-full rounded border object-contain object-top" src={`/api/evidence/${s.screenshot_evidence_id}/content`} />}<figcaption className="text-xs">{s.url}</figcaption></figure>)}</div>
          <Table head={["Measure", "Value", "Class"]} rows={cmp.data.similarities.map((s: any) => [s.description, <code className="text-xs">{JSON.stringify(s.value)}</code>, <Pill tone={s.class === "TECHNICAL_CORRELATION" ? "amber" : "blue"}>{s.class}</Pill>])} />
          <p className="text-xs text-slate-500">{cmp.data.similarities[0]?.caveat}</p></>)}
      </Card>
    </div>
  );
}

function Risk({ d }: { d: any }) {
  const rows = d.risk.contributions as any[];
  return (
    <div className="space-y-3">
      <Card title="Five dimensions · P = 100[1 − Π(1 − α_d·S_d/100)]">
        <div className="grid gap-4 md:grid-cols-2"><div>{Object.entries(d.dossier.dimension_scores).map(([k, v]) => <ScoreBar key={k} label={k} value={v as any} />)}</div>
          <Kv rows={[["Priority", <NA v={d.dossier.investigation_priority} />], ["Level", d.dossier.overall_risk_level], ["Weights", d.risk.assessment?.weights_version + " (expert priors, uncalibrated)"], ["Floors", d.dossier.floors_applied.map((f: any) => f.rule).join("; ") || "none"]]} /></div>
      </Card>
      <Card title="Every contribution: weight, corroboration, evidence, reason">
        <Table head={["Indicator", "Dim", "Tier", "Family", "Original w", "Effective w", "Conf.", "Corroboration", "Marginal pts", "Counted", "Evidence", "Reason"]}
          rows={rows.map((c) => [c.indicator_id, c.dimension, c.tier, c.evidence_family, c.original_weight, c.effective_weight, c.detector_confidence, c.corroboration_ref || "—", c.contribution, c.counted ? "yes" : "no", <EvLink id={c.evidence_id} />, <span className="text-xs">{c.reason}</span>])} />
      </Card>
    </div>
  );
}

function Reports({ d, setErr }: { d: any; reload: () => void; setErr: (e: unknown) => void }) {
  const { can } = useAuth();
  const nav = useNavigate();
  const D = d.dossier;
  const [fmt, setFmt] = useState("pdf");
  const dl = async (path: string, name: string) => { try { await download(path, name); } catch (e) { setErr(e); } };
  const mk = async () => { try { await api(`/api/cases/${D.case_id}/notice`, { method: "POST" }); nav("/notices"); } catch (e) { setErr(e); } };
  return (
    <div className="grid gap-3 lg:grid-cols-2">
      <Card title="Investigation reports (traceable to evidence)">
        <select className="input mb-2 w-40" value={fmt} onChange={(e) => setFmt(e.target.value)} aria-label="Format">{["pdf", "docx", "csv", "xlsx"].map((f) => <option key={f}>{f}</option>)}</select>
        <ul className="space-y-1">{REPORTS.map((r) => <li key={r}><button className="btn-secondary w-full justify-start" disabled={!can("report")} onClick={() => dl(`/api/cases/${D.case_id}/report/${r}.${fmt}`, `${r}.${fmt}`)}>{r.replace(/_/g, " ")} (.{fmt})</button></li>)}</ul>
      </Card>
      <Card title="Draft Section 79(3)(b) notice">
        <p className="text-sm">A draft can be prepared only after two-officer verification of Scam status, and remains a DRAFT until a DIG-level approver approves it. NETRA never sends or issues notices.</p>
        <button className="btn-primary mt-2" disabled={!can("notice_draft") || D.case_status !== "Scam"} onClick={mk}>Prepare draft notice</button>
        {D.case_status !== "Scam" && <p className="mt-1 text-xs text-amber-800">Disabled: case status is {D.case_status}, not a two-officer-verified Scam.</p>}
        <h4 className="mt-3 text-xs font-semibold text-slate-500">EXISTING DRAFTS</h4>
        <Table head={["Notice", "Status"]} rows={d.notices.map((n: any) => [`#${n.id}`, n.status])} empty="None." />
      </Card>
      <Card title="Evidence"><button className="btn-secondary" onClick={() => nav("/evidence?capture=" + d.capture.id)}>Open evidence vault for capture #{d.capture.id}</button></Card>
    </div>
  );
}
