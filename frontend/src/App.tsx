import { useEffect, useState } from "react";
import { Link, NavLink, Navigate, Route, Routes, useLocation } from "react-router-dom";
import { api } from "./api";
import { useAuth } from "./auth";
import ErrorBoundary from "./components/ErrorBoundary";
import { AiModeBanner, Pill, Spinner, useLoad } from "./components/ui";
import { useLang } from "./i18n";
import Admin from "./pages/Admin";
import Alerts from "./pages/Alerts";
import Blacklist from "./pages/Blacklist";
import Cases from "./pages/Cases";
import ComplaintDetail from "./pages/ComplaintDetail";
import Complaints from "./pages/Complaints";
import Dashboard from "./pages/Dashboard";
import Domains from "./pages/Domains";
import Evidence from "./pages/Evidence";
import ImportPage from "./pages/ImportPage";
import Indicators from "./pages/Indicators";
import Infrastructure from "./pages/Infrastructure";
import Login from "./pages/Login";
import Monitoring from "./pages/Monitoring";
import Notices from "./pages/Notices";
import Payments from "./pages/Payments";
import ReviewQueue from "./pages/ReviewQueue";
import Workspace from "./pages/Workspace";

const NAV: [string, string, string][] = [
  ["/", "dashboard", "Dashboard"], ["/import", "import", "Complaint import"], ["/complaints", "complaints", "Complaints"],
  ["/indicators", "indicators", "Indicators"], ["/domains", "domains", "Domains"], ["/blacklist", "blacklist", "Blacklist search"],
  ["/cases", "cases", "Investigations"], ["/payments", "payments", "Payment intelligence"], ["/infrastructure", "infrastructure", "Infrastructure"],
  ["/monitoring", "monitoring", "Monitoring"], ["/alerts", "alerts", "Alerts & changes"], ["/evidence", "evidence", "Evidence vault"],
  ["/review", "review", "Verification queue"], ["/notices", "notices", "Notices"], ["/admin", "admin", "Administration"],
];

function Shell({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const { lang, setLang, t } = useLang();
  const { pathname } = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);
  useEffect(() => setMenuOpen(false), [pathname]);
  const ai = useLoad(() => api("/api/ai/status"), []);
  const dash = useLoad(() => api("/api/dashboard"), [pathname]);
  return (
    <div className="flex min-h-screen flex-col md:flex-row">
      <aside id="primary-nav" className={`${menuOpen ? "block" : "hidden"} w-full shrink-0 bg-navy-900 text-slate-200 md:block md:w-56`} aria-label="Primary navigation">
        <Link to="/" className="block border-b border-navy-700 px-4 py-3">
          <div className="text-xl font-bold tracking-widest text-white">NETRA</div>
          <div className="text-[11px] leading-tight text-slate-300">{t("tagline")}</div>
        </Link>
        <nav className="py-2">
          {NAV.map(([to, key, label]) => (
            <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => `block px-4 py-1.5 text-sm ${isActive ? "bg-khaki font-semibold text-ink" : "hover:bg-navy-800"}`}>
              {lang === "en" ? label : t(key)}
            </NavLink>
          ))}
        </nav>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex flex-wrap items-center gap-3 border-b border-slate-200 bg-navy-900 px-4 py-2 text-sm text-white">
          <button className="btn-secondary md:hidden" onClick={() => setMenuOpen(!menuOpen)} aria-expanded={menuOpen} aria-controls="primary-nav">{t("menu")}</button>
          <AiModeBanner mode={ai.data?.mode} model={ai.data?.model} />
          {dash.data?.synthetic_only && <Pill tone="purple" title="All records in this database are fictional demonstration data">SYNTHETIC DATA ONLY</Pill>}
          <span className="ml-auto">{user?.display_name} · <Pill tone="blue">{user?.role}</Pill></span>
          <button className="btn-secondary" onClick={() => setLang(lang === "en" ? "ta" : "en")} aria-label="Switch language">{lang === "en" ? "தமிழ்" : "English"}</button>
          <button className="btn-secondary" onClick={logout}>{t("signout")}</button>
        </header>
        <main className="min-w-0 flex-1 p-3 md:p-4">
          <ErrorBoundary resetKey={pathname} title={t("crashed")} retry={t("retry")}>{children}</ErrorBoundary>
        </main>
        <footer className="border-t border-slate-200 bg-card px-4 py-1.5 text-xs text-slate-500">
          {t("footer")}
        </footer>
      </div>
    </div>
  );
}

export default function App() {
  const { user, loading } = useAuth();
  const loc = useLocation();
  useEffect(() => { document.documentElement.lang = localStorage.getItem("netra-lang") || "en"; }, [loc]);
  if (loading) return <Spinner />;
  if (!user) return <Login />;
  return (
    <Shell>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/import" element={<ImportPage />} />
        <Route path="/complaints" element={<Complaints />} />
        <Route path="/complaints/:id" element={<ComplaintDetail />} />
        <Route path="/indicators" element={<Indicators />} />
        <Route path="/domains" element={<Domains />} />
        <Route path="/domains/:id" element={<Domains />} />
        <Route path="/blacklist" element={<Blacklist />} />
        <Route path="/cases" element={<Cases />} />
        <Route path="/cases/:id" element={<Workspace />} />
        <Route path="/cases/:id/:tab" element={<Workspace />} />
        <Route path="/payments" element={<Payments />} />
        <Route path="/infrastructure" element={<Infrastructure />} />
        <Route path="/monitoring" element={<Monitoring />} />
        <Route path="/alerts" element={<Alerts />} />
        <Route path="/evidence" element={<Evidence />} />
        <Route path="/review" element={<ReviewQueue />} />
        <Route path="/notices" element={<Notices />} />
        <Route path="/admin" element={<Admin />} />
        <Route path="*" element={<Navigate to="/" />} />
      </Routes>
    </Shell>
  );
}
