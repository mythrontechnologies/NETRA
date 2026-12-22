import { Link } from "react-router-dom";
import { api } from "../api";
import { Card, ErrorBox, PageTitle, Pill, Spinner, Table, useLoad } from "../components/ui";

export default function Dashboard() {
  const { data: d, error, loading } = useLoad(() => api("/api/dashboard"), []);
  if (loading) return <Spinner />;
  if (!d) return <ErrorBox error={error} />;
  const tiles: [string, number, string][] = [
    ["Complaints processed", d.complaints, "/complaints"], ["Extracted indicators", d.indicators, "/indicators"], ["New domains", d.new_domains, "/domains"],
    ["Previously reported domains", d.previously_reported_domains, "/domains"], ["Blacklist records", d.blacklisted_indicators, "/blacklist"],
    ["Confirmed-blacklisted domains", d.blacklisted_domains, "/domains"], ["Domains under monitoring", d.domains_under_monitoring, "/monitoring"],
    ["Websites inspected", d.websites_inspected, "/cases"], ["High / Critical priorities", d.high_critical_priorities, "/cases"],
    ["Payment identifiers discovered", d.payment_identifiers, "/payments"], ["Pending human reviews", d.pending_reviews, "/review"],
  ];
  return (
    <>
      <PageTitle>Dashboard</PageTitle>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {tiles.map(([k, v, to]) => (
          <Link key={k} to={to} className="card p-3 hover:border-navy-700"><div className="text-2xl font-semibold text-navy-900" data-testid={`tile-${k}`}>{v}</div><div className="text-xs text-slate-600">{k}</div></Link>
        ))}
      </div>
      <Card title="Recent monitoring alerts" className="mt-4">
        <Table head={["When", "Domain", "Severity", "Changes"]} empty="No alerts yet."
          rows={d.recent_alerts.map((a: any) => [a.created_at, a.domain, <Pill tone={a.severity === "HIGH" ? "red" : "amber"}>{a.severity}</Pill>, a.changes.map((c: any) => c.field).join(", ")])} />
      </Card>
      <p className="mt-3 text-xs text-slate-500">All figures are computed from the database on each load.</p>
    </>
  );
}
