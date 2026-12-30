import { Link } from "react-router-dom";
import { api } from "../api";
import { Card, ErrorBox, LevelPill, NA, PageTitle, Pill, Table, useLoad } from "../components/ui";

export default function ReviewQueue() {
  const { data, error } = useLoad(() => api("/api/cases?size=200"), []);
  const open = (data ?? []).filter((c: any) => !["Scam", "Safe"].includes(c.status) || c.human_verification !== "Confirmed");
  return (
    <>
      <PageTitle>Verification queue</PageTitle>
      <ErrorBox error={error} />
      <Card title="Cases awaiting human decision">
        <p className="mb-2 text-xs text-slate-500">Highest priority first. A case proposed as Scam needs a second, different L2 officer. NETRA does not set final statuses by itself.</p>
        <Table head={["Case", "Domain", "Priority", "Level", "Status", "Step", "Recommended"]}
          rows={open.sort((a: any, b: any) => (b.priority ?? -1) - (a.priority ?? -1)).map((c: any) => [<Link className="text-sky-700 underline" to={`/cases/${c.case_id}`}>#{c.case_id}</Link>, c.domain, <NA v={c.priority} />, <LevelPill level={c.level} />, c.status, c.review_step ? <Pill tone={c.review_step === "PROPOSED_SCAM" ? "amber" : "slate"}>{c.review_step}</Pill> : "—", c.action_recommended])} empty="Queue is empty." />
      </Card>
    </>
  );
}
