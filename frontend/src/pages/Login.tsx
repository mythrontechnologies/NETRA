import { useState } from "react";
import art from "../assets/login-art.png";
import { useAuth } from "../auth";
import { ErrorBox } from "../components/ui";
import { useLang } from "../i18n";

const SAVED = "netra-officer-id";
const read = () => { try { return localStorage.getItem(SAVED) ?? ""; } catch { return ""; } };
const field = "w-full rounded-lg border border-slate-300 bg-white/60 py-3 px-4 text-base focus:border-navy-900 focus:outline-none focus:ring-2 focus:ring-navy-900";

export default function Login() {
  const { login } = useAuth();
  const { t, lang, setLang } = useLang();
  const [u, setU] = useState(read);
  const [p, setP] = useState("");
  const [show, setShow] = useState(false);
  const [remember, setRemember] = useState(() => read() !== "");
  const [err, setErr] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      // Only the Officer ID is ever stored, never the password.
      try { if (remember) localStorage.setItem(SAVED, u); else localStorage.removeItem(SAVED); } catch { /* storage blocked */ }
      await login(u, p);
    } catch (x) { setErr(x); } finally { setBusy(false); }
  };

  return (
    <div className="grid min-h-screen bg-page lg:grid-cols-[1.1fr_1fr]">
      <div className="flex flex-col justify-between bg-[#F4E2D1]">
        <div className="p-6 lg:p-10">
          <div className="font-serif text-4xl font-bold tracking-wide lg:text-6xl">NETRA</div>
          <div className="mt-2 text-sm font-semibold uppercase tracking-[0.2em] lg:text-xl">{t("police")}<br />{t("wing")}</div>
        </div>
        <img src={art} alt="" className="hidden max-h-[68vh] max-w-full self-start object-contain lg:block" style={{ maskImage: "linear-gradient(to bottom, transparent, black 5%), linear-gradient(to left, transparent, black 8%)", maskComposite: "intersect" }} />
      </div>
      <main className="flex items-center justify-center p-4">
        <form className="w-full max-w-md rounded-3xl border border-slate-200 bg-card p-8 shadow-lg" onSubmit={submit}>
          <div className="flex justify-end">
            <button type="button" className="text-sm underline" onClick={() => setLang(lang === "en" ? "ta" : "en")}>{lang === "en" ? "தமிழ்" : "English"}</button>
          </div>
          <h1 className="font-serif text-3xl font-bold">{t("welcome")}</h1>
          <p className="mt-1">{t("signInHelp")}</p>
          <div className="my-5 h-1.5 w-28 rounded bg-bronze" />
          <ErrorBox error={err} />
          <label className="sr-only" htmlFor="u">{t("officerId")}</label>
          <input id="u" required className={`${field} mb-4`} placeholder={t("officerId")} value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" />
          <label className="sr-only" htmlFor="p">{t("password")}</label>
          <div className="relative mb-4">
            <input id="p" required type={show ? "text" : "password"} className={`${field} pr-20`} placeholder={t("password")} value={p} onChange={(e) => setP(e.target.value)} autoComplete="current-password" />
            <button type="button" className="absolute inset-y-0 right-3 text-sm underline" onClick={() => setShow(!show)} aria-pressed={show} aria-label="Show characters">{show ? "Hide" : "Show"}</button>
          </div>
          <label className="mb-5 flex items-center gap-2 text-sm font-medium">
            <input type="checkbox" className="h-4 w-4 accent-[#4E4639]" checked={remember} onChange={(e) => setRemember(e.target.checked)} />
            {t("remember")}
          </label>
          <button className="btn-primary w-full !py-3 !text-base" disabled={busy}>{t("login")}</button>
          <p className="mt-4 text-center text-sm text-slate-600">{t("forgot")}</p>
          <p className="mt-3 text-center text-xs text-slate-500">{t("demo")}</p>
        </form>
      </main>
    </div>
  );
}
