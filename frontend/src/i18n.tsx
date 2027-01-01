import { createContext, useContext, useState, type ReactNode } from "react";

export type Lang = "en" | "ta";
export const D: Record<string, { en: string; ta: string }> = {
  tagline: { en: "Evidence-led intelligence. Human-led decisions.", ta: "ஆதாரம் சார்ந்த நுண்ணறிவு. மனிதர்களின் முடிவுகள்." },
  dashboard: { en: "Dashboard", ta: "முகப்பு" }, import: { en: "Complaint import", ta: "புகார் இறக்குமதி" },
  complaints: { en: "Complaints", ta: "புகார்கள்" }, indicators: { en: "Indicators", ta: "குறிகாட்டிகள்" },
  domains: { en: "Domains", ta: "டொமைன்கள்" }, blacklist: { en: "Blacklist search", ta: "தடைப்பட்டியல் தேடல்" },
  cases: { en: "Investigations", ta: "விசாரணைகள்" }, payments: { en: "Payment intelligence", ta: "பணப்பரிவர்த்தனை நுண்ணறிவு" },
  infrastructure: { en: "Infrastructure", ta: "உள்கட்டமைப்பு" }, monitoring: { en: "Monitoring", ta: "கண்காணிப்பு" },
  alerts: { en: "Alerts & changes", ta: "எச்சரிக்கைகள்" }, evidence: { en: "Evidence vault", ta: "ஆதாரக் களஞ்சியம்" },
  review: { en: "Verification queue", ta: "சரிபார்ப்பு வரிசை" }, notices: { en: "Notices", ta: "அறிவிப்புகள்" },
  admin: { en: "Administration", ta: "நிர்வாகம்" }, signout: { en: "Sign out", ta: "வெளியேறு" },
  priority: { en: "Investigation priority", ta: "விசாரணை முன்னுரிமை" }, evidenceFirst: { en: "Evidence", ta: "ஆதாரம்" },
  humanDecides: { en: "Human verification", ta: "மனித சரிபார்ப்பு" }, notAssessed: { en: "NOT ASSESSED", ta: "மதிப்பிடப்படவில்லை" },
  menu: { en: "Menu", ta: "பட்டி" }, retry: { en: "Try again", ta: "மீண்டும் முயற்சிக்கவும்" },
  crashed: { en: "This screen could not be displayed", ta: "இந்தத் திரையைக் காட்ட முடியவில்லை" },
  footer: { en: "Investigation-support system. The AI assists. Evidence supports. Human officers decide. Priority scores are not probabilities of guilt.", ta: "விசாரணை உதவி அமைப்பு. AI உதவுகிறது. ஆதாரம் துணைநிற்கிறது. அதிகாரிகளே முடிவெடுக்கிறார்கள். முன்னுரிமை மதிப்பெண்கள் குற்றத்தின் நிகழ்தகவு அல்ல." },
  welcome: { en: "Welcome Back", ta: "மீண்டும் வருக" },
  signInHelp: { en: "Sign in to access the NETRA portal.", ta: "NETRA தளத்தைப் பயன்படுத்த உள்நுழையவும்." },
  officerId: { en: "Officer ID", ta: "அதிகாரி அடையாள எண்" },
  password: { en: "Password", ta: "கடவுச்சொல்" },
  login: { en: "Login", ta: "உள்நுழை" },
  remember: { en: "Remember my Officer ID", ta: "எனது அடையாள எண்ணை நினைவில் கொள்" },
  forgot: { en: "Forgot password or need an account? Contact your administrator.", ta: "கடவுச்சொல் மறந்துவிட்டதா அல்லது கணக்கு வேண்டுமா? நிர்வாகியைத் தொடர்பு கொள்ளவும்." },
  police: { en: "Tamil Nadu Police", ta: "தமிழ்நாடு காவல்துறை" },
  wing: { en: "Cyber Crime Wing", ta: "சைபர் குற்றப் பிரிவு" },
  demo: { en: "Demonstration build. All data is fictional.", ta: "செயல்விளக்கப் பதிப்பு. அனைத்துத் தரவும் கற்பனையானவை." },
  gIntake: { en: "Intake", ta: "பதிவு" },
  gInvestigate: { en: "Investigate", ta: "விசாரணை" },
  gMonitor: { en: "Monitor", ta: "கண்காணிப்பு" },
  gReview: { en: "Review", ta: "சரிபார்ப்பு" },
  gAdmin: { en: "Admin", ta: "நிர்வாகம்" },
  attention: { en: "Needs attention", ta: "கவனிக்க வேண்டியவை" },
  records: { en: "Records", ta: "பதிவுகள்" },
  recentAlerts: { en: "Recent monitoring alerts", ta: "சமீபத்திய கண்காணிப்பு எச்சரிக்கைகள்" },
  importBtn: { en: "Import complaints", ta: "புகார்களை இறக்குமதி செய்" },
  reviewBtn: { en: "Open review queue", ta: "சரிபார்ப்பு வரிசையைத் திற" },
};
type L = { lang: Lang; setLang: (l: Lang) => void; t: (k: string) => string };
const C = createContext<L>({ lang: "en", setLang: () => {}, t: (k) => k });
export const useLang = () => useContext(C);
export function LangProvider({ children }: { children: ReactNode }) {
  const [lang, setLang] = useState<Lang>((localStorage.getItem("netra-lang") as Lang) || "en");
  const set = (l: Lang) => { localStorage.setItem("netra-lang", l); setLang(l); };
  return <C.Provider value={{ lang, setLang: set, t: (k) => D[k]?.[lang] ?? D[k]?.en ?? k }}>{children}</C.Provider>;
}
