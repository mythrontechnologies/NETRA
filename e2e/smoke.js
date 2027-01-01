// Browser smoke test: logs in, seeds the synthetic demo, opens every screen, reports console/page errors.
const { chromium } = require("playwright");
const BASE = process.env.NETRA_URL || "http://127.0.0.1:8000";
const PW = process.env.NETRA_DEMO_PASSWORD || "netra-demo-2026";
const fs = require("fs");
const os = require("os");
const path = require("path");
(async () => {
  const b = await chromium.launch({ executablePath: process.env.NETRA_CHROMIUM_PATH || undefined, args: ["--no-sandbox"] });
  const p = await b.newPage({ viewport: { width: 1600, height: 1000 } });
  const errs = [];
  p.on("pageerror", e => errs.push("pageerror " + e.message));
  p.on("console", m => { if (m.type() === "error" && !m.text().includes("401 (Unauthorized)")) errs.push("console " + m.text()); });
  p.on("response", r => { if (r.url().includes("/api/") && r.status() >= 400 && r.status() !== 401) errs.push(`HTTP ${r.status()} ${r.url()}`); });
  const login = async (u) => { await p.goto(BASE + "/"); await p.getByLabel("Officer ID", { exact: true }).fill(u); await p.getByLabel("Password").fill(PW); await p.getByRole("button", { name: "Login" }).click(); await p.waitForSelector("nav, aside", {timeout: 15000}); };
  await login("admin");
  await p.goto(BASE + "/admin"); p.once("dialog", d => d.accept());
  await p.getByRole("button", { name: /Reset and reseed/ }).click(); await p.waitForResponse(r => r.url().endsWith("/api/admin/demo/seed"), { timeout: 300000 });
  await login("admin");
  await p.goto(BASE + "/admin"); await p.getByRole("button", { name: /Pre-inspect/ }).click(); await p.getByText(/Inspected \d+ lab sites/).waitFor({ timeout: 600000 });
  const routes = ["/", "/import", "/complaints", "/indicators", "/domains", "/blacklist", "/cases", "/payments", "/infrastructure", "/monitoring", "/alerts", "/evidence", "/review", "/notices", "/admin", "/cases/1", "/cases/1/forensics", "/cases/1/risk", "/cases/1/reports", "/complaints/1"];
  for (const r of routes) { await p.goto(BASE + r); await p.waitForLoadState("networkidle"); const t = (await p.locator("main").innerText().catch(() => "")).slice(0, 60).replace(/\n/g, " "); console.log(r, "->", t); }
  await p.goto(BASE + "/cases/1"); await p.waitForLoadState("networkidle");
  const shots = path.join(os.tmpdir(), "netra-smoke");
  fs.mkdirSync(shots, { recursive: true });
  await p.screenshot({ path: path.join(shots, "workspace.png"), fullPage: true });
  console.log("ERRORS:", errs.length); errs.forEach(e => console.log(" ", e));
  await b.close();
  if (errs.length) process.exitCode = 1;
})();
