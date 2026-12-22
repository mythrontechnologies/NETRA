"""Layer 1 — deterministic extraction with exact source spans (Tamil / English / romanised Tamil)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field as dc_field
from urllib.parse import urlsplit

import tldextract

_tld = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)  # bundled snapshot; no network

UPI_HANDLES = {
    "upi", "ybl", "ibl", "axl", "okaxis", "oksbi", "okhdfcbank", "okicici", "paytm", "apl", "fbl", "sbi",
    "icici", "hdfcbank", "axisbank", "kotak", "pnb", "boi", "cnrb", "barodampay", "yesbank", "idfcbank",
    "indus", "federal", "freecharge", "ikwik", "postbank", "airtel", "jupiteraxis", "pingpay", "waicici",
    "okbizaxis", "ptyes", "pthdfc", "ptsbi", "ptaxis", "unionbank", "uboi", "aubank", "rbl", "dbs",
    "slice", "naviaxis", "tapicici", "fam", "kaveribank", "mwupi", "growpay",  # last 3: synthetic lab handles
}
DIGITS = {ord(c): str(i) for i, c in enumerate("௦௧௨௩௪௫௬௭௮௯")}
DIGITS.update({ord(c): str(i) for i, c in enumerate("０１２３４５６７８９")})
SOCIAL_HOSTS = {"instagram.com": "INSTAGRAM", "facebook.com": "FACEBOOK", "fb.com": "FACEBOOK",
                "t.me": "TELEGRAM", "telegram.me": "TELEGRAM", "wa.me": "WHATSAPP",
                "chat.whatsapp.com": "WHATSAPP", "api.whatsapp.com": "WHATSAPP", "youtube.com": "SOCIAL_URL",
                "twitter.com": "SOCIAL_URL", "x.com": "SOCIAL_URL", "linkedin.com": "SOCIAL_URL"}
PAYMENT_HOST_HINTS = ("pay", "upi", "razorpay", "payu", "paytm", "cashfree", "ccavenue", "billdesk", "instamojo",
                      "phonepe", "gpay", "checkout")
CTX = {
    "INSTAGRAM": re.compile(r"insta(?:gram)?|\big\b|இன்ஸ்டா", re.I),
    "TELEGRAM": re.compile(r"telegram|\btg\b|டெலிகிராம்|டெலிகிரா", re.I),
    "FACEBOOK": re.compile(r"facebook|\bfb\b|ஃபேஸ்புக்|பேஸ்புக்", re.I),
    "WHATSAPP": re.compile(r"whats\s?app|வாட்ஸ்அப்|வாட்சப்|\bwa\b", re.I),
}
URL_RE = re.compile(r"(?i)\b(?:(?:https?|hxxps?)://|www\.)[^\s<>\"'\]\)\}，。]+")
BARE_RE = re.compile(r"(?i)(?<![@\w./-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w@-])(?:/[^\s<>\"']*)?")
EMAIL_RE = re.compile(r"(?i)[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}")
UPI_RE = re.compile(r"(?i)(?<![\w.%+-])[a-z0-9][a-z0-9._-]{1,48}@[a-z][a-z0-9]{1,30}(?![\w-]*\.[a-z])\b")
PHONE_RE = re.compile(r"(?<![\d])(?:(?:\+|00)?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?![\d])")
HANDLE_RE = re.compile(r"(?<![\w@])@([A-Za-z0-9._]{3,30})")
IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
TRAIL = ".,;:!?)]}>'\""


@dataclass
class Entity:
    type: str
    raw: str
    normalized: str
    start: int
    end: int
    field: str = "narrative"
    method: str = "DETERMINISTIC"
    confidence: float = 1.0
    uncertainty: str = ""
    needs_review: bool = False
    context: str = ""
    extra: dict = dc_field(default_factory=dict)


def fold_digits(text: str) -> str:
    """Same-length digit folding so spans stay valid against the original text."""
    return text.translate(DIGITS)


def registered_domain(host: str) -> str:
    ext = _tld(host)
    if ext.suffix:
        return f"{ext.domain}.{ext.suffix}".lower()
    if host.endswith(".test"):
        parts = host.split(".")
        return ".".join(parts[-2:])
    return host.lower()


def valid_host(host: str) -> bool:
    host = host.lower().strip(".")
    if len(host) > 253 or "." not in host:
        return False
    if host.endswith(".test"):
        return True
    ext = _tld(host)
    return bool(ext.suffix and ext.domain)


def normalize_url(raw: str) -> tuple[str, str] | None:
    u = raw.rstrip(TRAIL)
    u = re.sub(r"(?i)^hxxp", "http", u)
    if not re.match(r"(?i)^https?://", u):
        u = "http://" + u
    try:
        p = urlsplit(u)
        host = (p.hostname or "").lower().rstrip(".")
    except ValueError:
        return None
    if not valid_host(host):
        return None
    port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
    path = p.path or ""
    q = f"?{p.query}" if p.query else ""
    return f"{p.scheme.lower()}://{host}{port}{path}{q}", host


def normalize_phone(raw: str) -> str:
    d = re.sub(r"\D", "", raw)
    return "+91" + d[-10:]


def normalize_upi(raw: str) -> str:
    return raw.lower()


def _ctx(text: str, start: int, end: int, n: int = 40) -> str:
    return text[max(0, start - n):end + n]


def _overlaps(spans: list[tuple[int, int]], s: int, e: int) -> bool:
    return any(s < b and a < e for a, b in spans)


def extract(text: str, field_name: str = "narrative") -> list[Entity]:
    out: list[Entity] = []
    if not text:
        return out
    folded = fold_digits(text)
    taken: list[tuple[int, int]] = []

    def add(ent: Entity, claim=True):
        out.append(ent)
        if claim:
            taken.append((ent.start, ent.end))

    # 1. URLs (explicit scheme / www.)
    def add_url(raw_m: str, start: int, bare: bool):
        raw = raw_m.rstrip(TRAIL)
        n = normalize_url(raw)
        if not n:
            return
        url, host = n
        end = start + len(raw)
        rd = registered_domain(host)
        path = urlsplit(url).path.strip("/")
        typ = "URL"
        soc = next((v for k, v in SOCIAL_HOSTS.items() if host == k or host.endswith("." + k)), None)
        if soc:
            typ = soc
        elif any(h in host for h in PAYMENT_HOST_HINTS) or "upi://" in raw.lower():
            typ = "PAYMENT_URL"
        elif bare and not path:
            typ = "DOMAIN"
        unc = "Bare domain without scheme" if bare else ""
        extra = {"host": host, "registered_domain": rd, "path": path}
        if soc and path:
            extra["handle"] = path.split("/")[0]
        add(Entity(typ, text[start:end], host if typ == "DOMAIN" else url, start, end, field_name,
                   confidence=0.9 if bare else 1.0, uncertainty=unc, context=_ctx(text, start, end), extra=extra))
        if typ not in ("DOMAIN",) and not soc:
            i = raw.lower().find(host)
            ds = start + (i if i >= 0 else 0)
            add(Entity("DOMAIN", text[ds:ds + len(host)], host, ds, ds + len(host), field_name,
                       context=_ctx(text, start, end), extra={"registered_domain": rd}), claim=False)

    for m in URL_RE.finditer(folded):
        add_url(m.group(0), m.start(), False)
    # upi:// deep links
    for m in re.finditer(r"(?i)upi://pay\?[^\s<>\"']+", folded):
        raw = m.group(0).rstrip(TRAIL)
        pa = re.search(r"(?i)[?&]pa=([^&\s]+)", raw)
        add(Entity("PAYMENT_URL", text[m.start():m.start() + len(raw)], raw, m.start(), m.start() + len(raw),
                   field_name, extra={"payee": pa.group(1).lower() if pa else ""}))
        if pa:
            ps = m.start() + raw.lower().find(pa.group(1).lower())
            add(Entity("UPI", pa.group(1), normalize_upi(pa.group(1)), ps, ps + len(pa.group(1)), field_name,
                       context="upi deep link"), claim=False)
    # 2. Emails
    for m in EMAIL_RE.finditer(folded):
        if _overlaps(taken, m.start(), m.end()):
            continue
        add(Entity("EMAIL", text[m.start():m.end()], m.group(0).lower(), m.start(), m.end(), field_name,
                   context=_ctx(text, m.start(), m.end())))
    # 3. UPI ids (provider handle must be known or context says UPI)
    for m in UPI_RE.finditer(folded):
        if _overlaps(taken, m.start(), m.end()):
            continue
        handle = m.group(0).split("@")[1].lower()
        ctx = _ctx(text, m.start(), m.end(), 50).lower()
        known = handle in UPI_HANDLES
        ctxhit = bool(re.search(r"upi|gpay|google ?pay|phonepe|paytm|bhim|யூபிஐ|pay to|send to|அனுப்ப", ctx))
        if known or ctxhit:
            add(Entity("UPI", text[m.start():m.end()], normalize_upi(m.group(0)), m.start(), m.end(), field_name,
                       confidence=1.0 if known else 0.8,
                       uncertainty="" if known else "Unknown UPI handle; accepted from context words",
                       needs_review=not known, context=_ctx(text, m.start(), m.end())))
    # 4. Phones
    for m in PHONE_RE.finditer(folded):
        if _overlaps(taken, m.start(), m.end()):
            continue
        add(Entity("PHONE", text[m.start():m.end()], normalize_phone(m.group(0)), m.start(), m.end(), field_name,
                   context=_ctx(text, m.start(), m.end())))
        ctx = _ctx(folded, m.start(), m.end(), 35)
        if CTX["WHATSAPP"].search(ctx):
            add(Entity("WHATSAPP", text[m.start():m.end()], normalize_phone(m.group(0)), m.start(), m.end(),
                       field_name, confidence=0.85, uncertainty="WhatsApp inferred from nearby wording",
                       context=ctx), claim=False)
    # 5. @handles with platform context
    for m in HANDLE_RE.finditer(folded):
        s, e = m.start(), m.end()
        if _overlaps(taken, s, e):
            continue
        ctx = _ctx(folded, s, e, 45)
        plat = next((k for k, rx in CTX.items() if rx.search(ctx) and k != "WHATSAPP"), None)
        if plat:
            add(Entity(plat, text[s:e], m.group(1).lower(), s, e, field_name, confidence=0.9,
                       uncertainty="Platform inferred from nearby wording", context=_ctx(text, s, e, 45),
                       extra={"handle": m.group(1).lower()}))
        else:
            add(Entity("HANDLE_UNKNOWN_PLATFORM", text[s:e], m.group(1).lower(), s, e, field_name, confidence=0.5,
                       uncertainty="Handle without stated platform", needs_review=True,
                       context=_ctx(text, s, e, 45)))
    # 6. bare domains (no scheme)
    for m in BARE_RE.finditer(folded):
        raw = m.group(0).rstrip(TRAIL)
        s_, e_ = m.start(), m.start() + len(raw)
        if _overlaps(taken, s_, e_) or re.fullmatch(r"[\d.]+", raw):
            continue
        add_url(raw, s_, True)
    # 7. IFSC
    for m in IFSC_RE.finditer(text):
        if not _overlaps(taken, m.start(), m.end()):
            add(Entity("IFSC", m.group(0), m.group(0), m.start(), m.end(), field_name,
                       context=_ctx(text, m.start(), m.end())))
    return sorted(out, key=lambda x: (x.start, x.type))


def dedupe(entities: list[Entity]) -> list[Entity]:
    seen, res = set(), []
    for e in entities:
        k = (e.type, e.normalized, e.field, e.start)
        if k not in seen:
            seen.add(k)
            res.append(e)
    return res
