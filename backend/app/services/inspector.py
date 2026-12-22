"""C4 safe website inspection in a disposable Chromium (Playwright).

Policy: read-only. No clicks, no typing, no form submission, no non-GET requests, no downloads executed, no
CAPTCHA/login bypass. Every request the browser makes (including redirects and sub-resources) is re-validated against
the SSRF policy; a new browser + context is created per inspection and destroyed afterwards."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from ..config import get_settings
from .htmlanalysis import analyze_html, classify_access, dhash
from .ssrf import safe_fetch


@dataclass
class InspectResult:
    original_url: str
    final_url: str = ""
    http_status: int | None = None
    access_state: str = "TIMEOUT"
    access_detail: str = ""
    chain: list[dict] = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    raw_html: str = ""
    dom_html: str = ""
    screenshot: bytes = b""
    analysis: dict = field(default_factory=dict)
    network: dict = field(default_factory=dict)
    environment: dict = field(default_factory=dict)
    resources: dict[str, bytes] = field(default_factory=dict)
    qr_candidates: list[dict] = field(default_factory=list)
    download: dict | None = None
    error_code: str = ""
    error: str = ""
    captured_at: float = field(default_factory=time.time)
    remote_ip: str = ""


def _chromium_path() -> str | None:
    """Use NETRA_CHROMIUM_PATH, else a pre-installed Chromium if Playwright's own build is absent."""
    import glob
    p = os.environ.get("NETRA_CHROMIUM_PATH")
    if p:
        return p
    if glob.glob(os.path.expanduser("~/.cache/ms-playwright/chromium-*")) or os.environ.get("PLAYWRIGHT_BROWSERS_PATH") == "0":
        return None
    for pat in ("/opt/pw-browsers/chromium-*/chrome-linux*/chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"):
        m = sorted(glob.glob(pat))
        if m:
            return m[-1]
    return None


def _env_info(browser_version: str, lab: bool) -> dict:
    s = get_settings()
    return {"engine": "Chromium (Playwright, headless)", "browser_version": browser_version,
            "disposable_context": True, "javascript": True, "form_submission": "disabled", "non_get_requests": "blocked",
            "downloads": "not executed; quarantined by hash only", "service_workers": "blocked",
            "ssrf_policy": "per-request validation: public IPs only, redirect limit "
                           f"{s.inspect_max_redirects}, request cap {s.inspect_max_requests}",
            "egress": "lab-only (synthetic .test)" if lab else "public internet via filtered policy",
            "known_limits": "Browser resolves DNS itself; per-request validation is a check-then-connect control. "
                           "Network-level egress filtering (see docker-compose inspect network) is the defence in depth."}


def inspect_url(url: str, resolver=None) -> InspectResult:
    """Two-stage inspection:
    1. Pre-flight with the pinned, validated fetcher: authoritative redirect chain, status, headers, download check.
    2. Render the FINAL url in a disposable Chromium whose every request is fulfilled by the same pinned fetcher
       (the browser has no network of its own; a dead proxy catches anything not intercepted)."""
    s = get_settings()
    res = InspectResult(original_url=url)
    res.environment = _env_info("n/a", False)
    pre = safe_fetch(url, resolver)
    res.chain = pre.chain
    res.final_url = pre.final_url or url
    res.http_status, res.headers, res.remote_ip = pre.status, pre.headers, pre.remote_ip
    res.network = {"requests": [], "blocked": [], "request_count": 0}
    if not pre.ok:
        res.error, res.error_code = pre.error, pre.error_code
        res.access_state, res.access_detail = classify_access(None, {}, "", {}, pre.error_code, url, res.final_url)
        res.access_detail = f"{res.access_detail} — {pre.error}"[:480]
        res.network["blocked"] = [{"url": url, "reason": pre.error, "code": pre.error_code}]
        return res
    ctype = res.headers.get("content-type", "").lower()
    disp = res.headers.get("content-disposition", "").lower()
    if "attachment" in disp or any(x in ctype for x in ("vnd.android.package-archive", "x-msdownload", "zip", "octet-stream")):
        res.download = {"url": res.final_url, "size": len(pre.body), "content_type": ctype, "disposition": disp,
                        "body": pre.body[:2_000_000], "executed": False}
        res.access_state, res.access_detail = "DOWNLOAD_OFFERED", f"{ctype} {disp}".strip()
        return res  # never opened in the browser, never executed

    from playwright.sync_api import Error as PWError, TimeoutError as PWTimeout, sync_playwright

    reqs: list[dict] = []
    blocked: list[dict] = []
    bodies: dict[str, bytes] = {}
    n_req = {"n": 0}
    tls_errors: list[str] = []
    with sync_playwright() as pw:
        args = ["--disable-background-networking", "--disable-dns-prefetch", "--no-first-run", "--mute-audio",
                "--proxy-server=http://127.0.0.1:9", "--proxy-bypass-list=<-loopback>"]
        if os.environ.get("NETRA_BROWSER_NO_SANDBOX", "1") == "1":
            args.append("--no-sandbox")
        browser = pw.chromium.launch(headless=True, args=args, executable_path=_chromium_path())
        try:
            ctx = browser.new_context(viewport={"width": 1280, "height": 900}, accept_downloads=False,
                                      service_workers="block", java_script_enabled=True, ignore_https_errors=False,
                                      user_agent="Mozilla/5.0 (NETRA-Inspector; investigation-support; read-only)")
            page = ctx.new_page()
            page.set_default_timeout(s.inspect_timeout_s * 1000)

            def handler(route):
                rq = route.request
                n_req["n"] += 1
                if rq.url.startswith(("data:", "blob:", "about:")):
                    return route.continue_()
                if rq.method != "GET":
                    blocked.append({"url": rq.url, "reason": f"non-GET ({rq.method}) blocked by policy"})
                    return route.abort("blockedbyclient")
                if n_req["n"] > s.inspect_max_requests:
                    blocked.append({"url": rq.url, "reason": "request cap exceeded"})
                    return route.abort("blockedbyclient")
                fr = safe_fetch(rq.url, resolver)  # validated hops, pinned IPs, redirects resolved here
                if not fr.ok:
                    blocked.append({"url": rq.url, "reason": fr.error, "code": fr.error_code})
                    if fr.error_code == "TLS_ERROR":
                        tls_errors.append(rq.url)
                    code = {"DNS_FAILURE": "namenotresolved", "TIMEOUT": "timedout", "TLS_ERROR": "connectionfailed",
                            "CONNECT_ERROR": "connectionrefused"}.get(fr.error_code, "blockedbyclient")
                    return route.abort(code)
                hdrs = {k: v for k, v in fr.headers.items() if k not in ("content-encoding", "transfer-encoding", "content-length", "connection", "location")}
                reqs.append({"url": rq.url, "final_url": fr.final_url, "status": fr.status, "type": rq.resource_type,
                             "method": "GET", "hops": len(fr.chain)})
                ct = fr.headers.get("content-type", "")
                if fr.status == 200 and len(bodies) < 40 and any(x in ct for x in ("image", "css", "javascript")) and len(fr.body) <= 500_000:
                    bodies[rq.url] = fr.body
                return route.fulfill(status=fr.status, headers=hdrs, body=fr.body)

            page.route("**/*", handler)
            page.on("requestfailed", lambda r: blocked.append({"url": r.url, "reason": f"request failed: {r.failure}"})
                    if r.failure and "blockedbyclient" not in str(r.failure) else None)
            nav_err = ""
            resp = None
            try:
                resp = page.goto(res.final_url, wait_until="load", timeout=s.inspect_timeout_s * 1000)
                try:
                    page.wait_for_load_state("networkidle", timeout=3000)
                except PWTimeout:
                    pass
            except PWTimeout:
                nav_err = "TIMEOUT"
            except PWError as e:
                m = str(e)
                nav_err = ("DNS_FAILURE" if "ERR_NAME_NOT_RESOLVED" in m else "TLS_ERROR" if ("ERR_CERT" in m or tls_errors)
                           else "TIMEOUT" if "TIMED_OUT" in m else "BLOCKED" if "BLOCKED_BY_CLIENT" in m else "FETCH_ERROR")
                res.error = m.splitlines()[0][:300]
            res.environment = _env_info(browser.version, "lab" in str(pre.chain) or res.final_url.split("/")[2].endswith(".test"))
            if resp is not None:
                try:
                    res.raw_html = pre.body.decode("utf-8", "replace") if "html" in ctype or not ctype else ""
                    res.dom_html = page.content()
                    res.screenshot = page.screenshot(type="png", full_page=False)
                except Exception:
                    pass
            res.resources = bodies
            res.network = {"requests": reqs[:200], "blocked": blocked[:100], "request_count": n_req["n"]}
            res.error_code = nav_err
        finally:
            browser.close()  # disposable: nothing persists
    html = res.dom_html or res.raw_html
    res.analysis = analyze_html(html, res.final_url, bodies) if html else {}
    res.access_state, res.access_detail = classify_access(
        res.http_status, res.headers, res.analysis.get("visible_text", ""), res.analysis, res.error_code, url, res.final_url)
    if res.screenshot:
        try:
            res.analysis["screenshot_dhash"] = dhash(res.screenshot)
        except Exception:
            pass
    from .payments import decode_qr
    import re as _re
    for im in res.analysis.get("images", []):
        body = bodies.get(im["src"])
        looks = bool(_re.search(r"(?i)qr|scan|pay", im["alt"] + im["src"]))
        texts = decode_qr(body) if body else []
        for t in texts:
            res.qr_candidates.append({"text": t, "image_url": im["src"]})
        if not texts and looks:
            res.qr_candidates.append({"text": None, "image_url": im["src"]})
    return res
