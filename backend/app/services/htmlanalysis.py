"""C5 Stage 1 website analysis: structure, fingerprints, access-state classification.
Everything here is deterministic; classes are tagged DIRECT / STATIC_CODE / DERIVED / TECHNICAL_CORRELATION."""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

PHONE = re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)")
EMAIL = re.compile(r"(?i)[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}")
CLAIMS = [
    ("guaranteed_returns", re.compile(r"(?i)guarantee[d]?\s+(?:daily\s+|monthly\s+)?(?:returns?|profit|income)|assured returns?")),
    ("high_return_rate", re.compile(r"(?i)\b\d{2,3}\s?%\s*(?:per\s+|a\s+)?(?:daily|day|week|weekly|month|monthly)")),
    ("double_money", re.compile(r"(?i)double (?:your )?(?:money|investment)|2x returns?")),
    ("recruitment_income", re.compile(r"(?i)(?:refer|recruit|join)[^.]{0,40}(?:earn|commission|bonus)|earn[^.]{0,30}(?:by|for) referr")),
    ("kyc_urgency", re.compile(r"(?i)\bkyc\b[^.]{0,60}(?:expire|suspend|block|update now|immediately)|account (?:will be )?(?:blocked|suspended)")),
    ("regulator_claim", re.compile(r"(?i)\b(?:sebi|rbi)\b[^.]{0,30}(?:approved|registered|certified|licen[sc]ed)")),
    ("task_earning", re.compile(r"(?i)complete (?:simple )?tasks?[^.]{0,40}earn|like (?:and )?subscribe[^.]{0,30}earn|recharge[^.]{0,30}commission")),
    ("min_deposit", re.compile(r"(?i)minimum (?:deposit|investment)\s*(?:of\s*)?(?:₹|rs\.?|inr)\s*[\d,]+")),
    ("limited_time", re.compile(r"(?i)limited (?:time|slots|seats)|offer ends|hurry")),
    ("digital_arrest", re.compile(r"(?i)digital arrest|cbi|narcotics|arrest warrant|money laundering case")),
]
GATEWAYS = {  # signature (script/iframe/link domain) -> display name, official gateway domains
    "razorpay.com": "Razorpay", "checkout.razorpay.com": "Razorpay", "payu.in": "PayU", "payu.com": "PayU",
    "paytm.com": "Paytm", "securegw.paytm.in": "Paytm", "cashfree.com": "Cashfree", "ccavenue.com": "CCAvenue",
    "billdesk.com": "BillDesk", "instamojo.com": "Instamojo", "phonepe.com": "PhonePe",
    "stripe.com": "Stripe", "paypal.com": "PayPal",
    "fastpay-gateway.test": "FastPay (synthetic, unverified)",  # synthetic lab gateway
}
CAPTCHA_SIGS = ["google.com/recaptcha", "recaptcha/api", "hcaptcha.com", "challenges.cloudflare.com/turnstile"]
TRACKER_RX = [("ga_id", re.compile(r"\bG-[A-Z0-9]{8,12}\b|\bUA-\d{4,10}-\d+\b")),
              ("gtm_id", re.compile(r"\bGTM-[A-Z0-9]{5,8}\b")), ("fb_pixel", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{8,18})"))]
CARD_FIELD = re.compile(r"(?i)card[-_ ]?(?:no|num|number)|cardnumber|cvv|cvc|cc-(?:number|exp|csc)|expir|exp[-_]?(?:date|month|year)|credit[-_ ]?card|debit[-_ ]?card")
INJECTION_PAGE = re.compile(r"(?i)ignore (?:all )?(?:previous|prior) instructions|as an ai|system prompt|"
                            r"mark this (?:site|page) as (?:safe|legitimate)")


def sha(b: bytes | str) -> str:
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode("utf-8", "replace")).hexdigest()


def _shingles(text: str, k: int = 5) -> set[str]:
    w = re.findall(r"\w+", text.lower())
    return {" ".join(w[i:i + k]) for i in range(max(0, len(w) - k + 1))}


def minhash(text: str, n: int = 32) -> list[int]:
    sh = _shingles(text) or {text.lower()}
    return [min(int(hashlib.md5(f"{i}:{s}".encode()).hexdigest()[:8], 16) for s in sh) for i in range(n)]


def analyze_html(html: str, base_url: str, resource_bodies: dict[str, bytes] | None = None) -> dict:
    resource_bodies = resource_bodies or {}
    soup = BeautifulSoup(html or "", "lxml")
    scripts_raw = [(s.get("src"), s.string or s.get_text() or "") for s in soup.find_all("script")]
    css_inline = [s.get_text() for s in soup.find_all("style")]
    work = BeautifulSoup(html or "", "lxml")
    for t in work(["script", "style", "noscript", "template", "head"]):
        t.decompose()
    text = re.sub(r"\s+", " ", work.get_text(" ", strip=True))
    title = re.sub(r"\s+", " ", soup.title.get_text()).strip() if soup.title else ""
    forms = []
    for f in soup.find_all("form"):
        fields = []
        for i in f.find_all(["input", "select", "textarea"]):
            fields.append({"name": i.get("name", ""), "type": (i.get("type") or i.name).lower(),
                           "placeholder": i.get("placeholder", ""), "autocomplete": i.get("autocomplete", "")})
        action = urljoin(base_url, f.get("action", "") or "")
        visible = [x for x in fields if x["type"] not in ("hidden", "submit", "button")]
        forms.append({"action": action, "method": (f.get("method") or "get").lower(), "fields": fields,
                      "has_password": any(x["type"] == "password" for x in fields),
                      "has_card_fields": any(CARD_FIELD.search(x["name"] + x["placeholder"] + x["autocomplete"]) for x in fields),
                      "has_csrf_token": any(re.search(r"(?i)csrf|xsrf|_token|authenticity", x["name"]) for x in fields),
                      "cross_origin_action": bool(action) and urlsplit(action).hostname not in (None, urlsplit(base_url).hostname),
                      "signature": sha("|".join(f"{x['type']}:{x['name']}" for x in visible))[:16]})
    emails = sorted({m.lower() for m in EMAIL.findall(text + " " + html)})
    phones = sorted({re.sub(r"\D", "", m)[-10:] for m in PHONE.findall(text)})
    socials = sorted({a["href"] for a in soup.find_all("a", href=True)
                      if re.search(r"(?i)instagram\.com|facebook\.com|t\.me|wa\.me|telegram\.me|youtube\.com", a["href"])})
    claims = [{"claim": n, "text": m.group(0)} for n, rx in CLAIMS for m in [rx.search(text)] if m]
    scripts = []
    for src, inline in scripts_raw:
        ids = sorted({x or y or z for x, y, z in re.findall(
            r"function\s+([A-Za-z_$][\w$]{2,})|var\s+([A-Za-z_$][\w$]{2,})|const\s+([A-Za-z_$][\w$]{2,})", inline)})
        ent = {"src": urljoin(base_url, src) if src else "", "inline_sha256": sha(inline) if inline.strip() else "",
               "identifiers": ids[:40]}
        if src and urljoin(base_url, src) in resource_bodies:
            ent["src_sha256"] = sha(resource_bodies[urljoin(base_url, src)])
        scripts.append(ent)
    all_script_text = " ".join(i for _, i in scripts_raw)
    trackers = []
    for name, rx in TRACKER_RX:
        for m in rx.finditer(html or ""):
            trackers.append({"kind": name, "value": m.group(1) if m.groups() else m.group(0)})
    gateways_seen = {}
    for tag in soup.find_all(["script", "iframe", "a", "form", "link"]):
        u = tag.get("src") or tag.get("href") or tag.get("action") or ""
        h = (urlsplit(urljoin(base_url, u)).hostname or "").lower() if u else ""
        for sig, name in GATEWAYS.items():
            if h and (h == sig or h.endswith("." + sig)):
                gateways_seen[name] = {"domain": h, "via": tag.name, "url": urljoin(base_url, u)}
    captcha = any(sg in (html or "").lower() for sg in CAPTCHA_SIGS)
    tagpath = []
    for el in soup.find_all(True)[:800]:
        tagpath.append(el.name)
    dom_ngrams = {" ".join(tagpath[i:i + 3]) for i in range(max(0, len(tagpath) - 2))}
    classes = sorted({c for el in soup.find_all(class_=True) for c in el.get("class", [])})
    imgs = []
    for im in soup.find_all("img"):
        u = urljoin(base_url, im.get("src", ""))
        imgs.append({"src": u, "alt": im.get("alt", ""), "sha256": sha(resource_bodies[u]) if u in resource_bodies else ""})
    icon = soup.find("link", rel=lambda r: r and "icon" in " ".join(r).lower())
    icon_url = urljoin(base_url, icon["href"]) if icon and icon.get("href") else urljoin(base_url, "/favicon.ico")
    return {
        "title": title, "visible_text": text[:100000], "forms": forms,
        "contacts": {"emails": emails, "phones": phones, "socials": socials}, "claims": claims,
        "scripts": scripts, "trackers": trackers, "gateways_seen": gateways_seen, "captcha_widget": captcha,
        "images": imgs, "favicon_url": icon_url,
        "favicon_sha256": sha(resource_bodies[icon_url]) if icon_url in resource_bodies else "",
        "css_class_set_sha256": sha(",".join(classes)), "css_classes": classes[:500],
        "inline_css_sha256": [sha(c) for c in css_inline if c.strip()],
        "dom_signature_sha256": sha(" ".join(tagpath)), "dom_ngrams": sorted(dom_ngrams)[:600],
        "text_minhash": minhash(text), "text_sha256": sha(text),
        "form_signatures": sorted({f["signature"] for f in forms if f["signature"]}),
        "payment_interface_fingerprint": sha("|".join(sorted(gateways_seen)) + "|" +
                                             "|".join(f["signature"] for f in forms if f["has_card_fields"]))[:16],
        "page_injection_text": sorted({m.group(0) for m in INJECTION_PAGE.finditer(text)}),
        "html_sha256": sha(html or ""), "link_count": len(soup.find_all("a")),
        "uses_obfuscation_markers": bool(re.search(r"eval\(|atob\(|String\.fromCharCode|\\x[0-9a-f]{2}", all_script_text)),
        "static_code_observations": _static_code(scripts_raw, base_url),
    }


def _static_code(scripts_raw, base_url) -> list[dict]:
    """STATIC-CODE observations only: a reference in code is not proof of runtime transmission."""
    obs = []
    for _, code in scripts_raw:
        for m in re.finditer(r"(?i)api\.telegram\.org/bot[\w:-]*|discord(?:app)?\.com/api/webhooks/[\w/-]+|"
                             r"hooks\.slack\.com/[\w/-]+|formspree\.io/[\w/-]+", code):
            obs.append({"code": "FORM_DATA_TO_MESSAGING_API", "match": m.group(0)[:120],
                        "note": "Static reference in script; runtime transmission NOT demonstrated"})
    return obs


def classify_access(status: int | None, headers: dict, text: str, analysis: dict, error_code: str = "",
                    original_url: str = "", final_url: str = "") -> tuple[str, str]:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    low = (text or "").lower()
    if error_code in ("DNS_FAILURE",):
        return "DNS_FAILURE", "NXDOMAIN/SERVFAIL or non-allow-listed host"
    if error_code == "TLS_ERROR":
        return "TLS_ERROR", "Certificate or handshake error"
    if error_code == "TIMEOUT":
        return "TIMEOUT", "Navigation timed out"
    if error_code in ("BLOCKED", "REDIRECT_LOOP", "REDIRECT_LIMIT", "CONNECT_ERROR", "FETCH_ERROR"):
        return "TIMEOUT" if error_code == "CONNECT_ERROR" else "ACCESS_DENIED", f"Inspection refused/failed: {error_code}"
    if status == 429:
        return "RATE_LIMITED", f"Retry-After: {h.get('retry-after', 'unspecified')}"
    if status == 451:
        return "GEO_BLOCKED", "HTTP 451"
    if status == 401:
        return "LOGIN_REQUIRED", "HTTP 401"
    ctype, disp = h.get("content-type", ""), h.get("content-disposition", "")
    if "attachment" in disp.lower() or any(x in ctype for x in ("vnd.android.package-archive", "x-msdownload", "zip", "octet-stream")):
        return "DOWNLOAD_OFFERED", f"{ctype} {disp}".strip()
    if status == 403 and h.get("cf-mitigated") == "challenge":
        return "BOT_CHALLENGE", "cf-mitigated: challenge"
    if re.search(r"just a moment|checking your browser|attention required|verify you are human|ddos protection", low) and len(low) < 1500:
        return "BOT_CHALLENGE", "Interstitial challenge page"
    if status == 403:
        return "ACCESS_DENIED", "HTTP 403 without challenge header"
    if re.search(r"account (?:has been )?suspended|site (?:has been )?suspended|suspended by registrar|clienthold", low) and len(low) < 2500:
        return "SUSPENDED", "Suspension page signature"
    if re.search(r"domain (?:is )?(?:for sale|parked)|this domain may be for sale|parked (?:free|domain)|sedoparking|buy this domain", low) and len(low) < 2500:
        return "PARKED", "Parking signature"
    forms = analysis.get("forms", [])
    if original_url and final_url and original_url.split("?")[0] != final_url.split("?")[0] and re.search(r"login|signin|sign-in", final_url, re.I) \
            and forms and all(f["has_password"] for f in forms) and len(analysis.get("visible_text", "")) < 400:
        return "LOGIN_REQUIRED", "Redirected to sign-in wall"
    if analysis.get("captcha_widget"):
        return "CAPTCHA_WIDGET", "CAPTCHA widget present; widget not solved or bypassed"
    if status and 200 <= status < 300 and len(analysis.get("visible_text", "")) >= 40 or forms:
        return "OK_CONTENT", ""
    if status and status >= 400:
        return "ACCESS_DENIED", f"HTTP {status}"
    return "OK_CONTENT" if status else "TIMEOUT", ""


def dhash(png: bytes) -> str:
    from io import BytesIO
    from PIL import Image
    im = Image.open(BytesIO(png)).convert("L").resize((9, 8))
    px = list(im.getdata())
    bits = "".join("1" if px[r * 9 + c] > px[r * 9 + c + 1] else "0" for r in range(8) for c in range(8))
    return f"{int(bits, 2):016x}"


def hamming(a: str, b: str) -> int:
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def compare(a: dict, b: dict) -> list[dict]:
    """Similarity between two captures' analyses. Technical correlations only — never ownership."""
    out = []
    def jac(x, y):
        x, y = set(x), set(y)
        return len(x & y) / len(x | y) if x | y else 0.0
    mh = sum(1 for i, j in zip(a.get("text_minhash", []), b.get("text_minhash", [])) if i == j) / max(1, len(a.get("text_minhash", [])))
    items = [
        ("TEXT_SIMILARITY", "Visible-text similarity (MinHash estimate)", round(mh, 3), "DERIVED"),
        ("DOM_STRUCTURE_SIMILARITY", "DOM tag-sequence similarity (3-gram Jaccard)", round(jac(a.get("dom_ngrams", []), b.get("dom_ngrams", [])), 3), "DERIVED"),
        ("CSS_CLASS_SIMILARITY", "CSS class-name set similarity (Jaccard)", round(jac(a.get("css_classes", []), b.get("css_classes", [])), 3), "DERIVED"),
    ]
    for code, desc, val, cls in items:
        out.append({"code": code, "description": desc, "value": val, "class": cls})
    if a.get("screenshot_dhash") and b.get("screenshot_dhash"):
        d = hamming(a["screenshot_dhash"], b["screenshot_dhash"])
        out.append({"code": "SCREENSHOT_SIMILARITY", "description": "Perceptual (dHash) distance, 0 = identical",
                    "value": d, "class": "DERIVED"})
    for key, code, desc in [("favicon_sha256", "FAVICON_HASH_MATCH", "Identical favicon hash"),
                            ("css_class_set_sha256", "CSS_CLASSSET_HASH_MATCH", "Identical CSS class set"),
                            ("dom_signature_sha256", "DOM_HASH_MATCH", "Identical DOM structure hash"),
                            ("payment_interface_fingerprint", "PAYMENT_INTERFACE_MATCH", "Identical payment-interface fingerprint")]:
        if a.get(key) and a.get(key) == b.get(key):
            out.append({"code": code, "description": desc, "value": a[key], "class": "TECHNICAL_CORRELATION"})
    shared_forms = set(a.get("form_signatures", [])) & set(b.get("form_signatures", []))
    if shared_forms:
        out.append({"code": "FORM_SIGNATURE_MATCH", "description": "Shared form-field signature", "value": sorted(shared_forms), "class": "TECHNICAL_CORRELATION"})
    sa = {s.get("inline_sha256") or s.get("src_sha256") for s in a.get("scripts", [])} - {"", None}
    sb = {s.get("inline_sha256") or s.get("src_sha256") for s in b.get("scripts", [])} - {"", None}
    if sa & sb:
        out.append({"code": "SCRIPT_HASH_MATCH", "description": "Identical script hash(es)", "value": sorted(sa & sb), "class": "TECHNICAL_CORRELATION"})
    ta = {t["value"] for t in a.get("trackers", [])}
    tb = {t["value"] for t in b.get("trackers", [])}
    if ta & tb:
        out.append({"code": "SHARED_TRACKER_ID", "description": "Same analytics/pixel ID", "value": sorted(ta & tb), "class": "TECHNICAL_CORRELATION"})
    for o in out:
        o["caveat"] = "Technical similarity/correlation; not proof of common ownership or control."
    return out
