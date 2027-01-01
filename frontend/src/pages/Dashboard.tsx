import { Link } from "react-router-dom";
import { api } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, PageTitle, Pill, Spinner, Table, useLoad } from "../components/ui";
import { useLang } from "../i18n";

type Tile = [label: string, value: number, to: string];

function Tiles({ tiles, big }: { tiles: Tile[]; big?: boolean }) {
  return (
    <div className={`grid gap-3 ${big ? "sm:grid-cols-2" : "grid-cols-2 md:grid-cols-3 xl:grid-cols-5"}`}>
      {tiles.map(([k, v, to]) => (
        <Link key={k} to={to} className={`card hover:border-navy-900 ${big ? "border-l-4 !border-l-bronze p-4" : "p-3"}`}>
          <div className={`font-semibold ${big ? "text-4xl" : "text-2xl"}`} data-testid={`tile-${k}`}>{v}</div>
          <div className={big ? "text-sm font-medium" : "text-xs text-slate-600"}>{k}</div>
        </Link>
      ))}
    </div>
  );
}

export default function Dashboard() {
  const { can } = useAuth();
  const { t } = useLang();
  const { data: d, error, loading } = useLoad(() => api("/api/dashboard"), []);
  if (loading) return <Spinner />;
  if (!d) return <ErrorBox error={error} />;
  const canReview = can("review") || can("verify_scam");
  const urgent: Tile[] = [
    ["Pending human reviews", d.pending_reviews, canReview ? "/review" : "/cases"],
    ["High / Critical priorities", d.high_critical_priorities, "/cases"],
  ];
  const records: Tile[] = [
    ["Complaints processed", d.complaints, "/complaints"], ["Extracted indicators", d.indicators, "/indicators"], ["New domains", d.new_domains, "/domains"],
    ["Previously reported domains", d.previously_reported_domains, "/domains"], ["Blacklist records", d.blacklisted_indicators, "/blacklist"],
    ["Confirmed-blacklisted domains", d.blacklisted_domains, "/domains"], ["Domains under monitoring", d.domains_under_monitoring, "/monitoring"],
    ["Websites inspected", d.websites_inspected, "/cases"], ["Payment identifiers discovered", d.payment_identifiers, "/payments"],
  ];
  // One clear primary action, chosen by what this role can do.
  const action = can("import") ? ["/import", t("importBtn")] : canReview ? ["/review", t("reviewBtn")] : null;
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <PageTitle>{t("dashboard")}</PageTitle>
        {action && <Link to={action[0]} className="btn-primary">{action[1]}</Link>}
      </div>
      <h2 className="mb-2 text-sm font-semibold uppercase tracking-wide">{t("attention")}</h2>
      <Tiles tiles={urgent} big />
      <h2 className="mb-2 mt-5 text-sm font-semibold uppercase tracking-wide">{t("records")}</h2>
      <Tiles tiles={records} />
      <Card title={t("recentAlerts")} className="mt-4">
        <Table head={["When", "Domain", "Severity", "Changes"]} empty="No alerts yet."
          rows={d.recent_alerts.map((a: any) => [a.created_at, a.domain, <Pill tone={a.severity === "HIGH" ? "red" : "amber"}>{a.severity}</Pill>, a.changes.map((c: any) => c.field).join(", ")])} />
      </Card>
      <p className="mt-3 text-xs text-slate-500">All figures are computed from the database on each load.</p>
    </>
  );
}
