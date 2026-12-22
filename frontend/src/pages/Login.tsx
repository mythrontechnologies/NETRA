import { useState } from "react";
import { useAuth } from "../auth";
import { ErrorBox } from "../components/ui";
import { useLang } from "../i18n";

export default function Login() {
  const { login } = useAuth();
  const { t } = useLang();
  const [u, setU] = useState("analyst1");
  const [p, setP] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  return (
    <div className="flex min-h-screen items-center justify-center bg-navy-900 p-4">
      <form className="w-96 rounded bg-white p-6 shadow" onSubmit={async (e) => { e.preventDefault(); setBusy(true); try { await login(u, p); } catch (x) { setErr(x); } finally { setBusy(false); } }}>
        <div className="mb-1 text-2xl font-bold tracking-widest text-navy-900">NETRA</div>
        <p className="mb-4 text-xs text-slate-600">Network Evidence, Threat Recognition &amp; Analysis<br />{t("tagline")}</p>
        <ErrorBox error={err} />
        <label className="mb-1 block text-sm" htmlFor="u">Officer ID</label>
        <input id="u" className="input mb-3" value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" />
        <label className="mb-1 block text-sm" htmlFor="p">Password</label>
        <input id="p" type="password" className="input mb-4" value={p} onChange={(e) => setP(e.target.value)} autoComplete="current-password" />
        <button className="btn-primary w-full" disabled={busy}>Sign in</button>
        <p className="mt-3 text-[11px] text-slate-500">Demonstration build — fictional data only. Demo officer IDs: analyst1, analyst2, verifier1, supervisor1, approver1, admin, auditor1 (password set by NETRA_DEMO_PASSWORD; see README).</p>
      </form>
    </div>
  );
}
