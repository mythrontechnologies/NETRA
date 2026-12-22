"""C6 Payment intelligence: detection (Stage 1) and the 16 official red flags."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

from ..extraction.deterministic import UPI_HANDLES, UPI_RE
from .htmlanalysis import GATEWAYS

# Configured intelligence for the gateway indicator. In production this comes from an authorised connector
# (e.g. RBI's published PA lists). Stage 1 ships ONLY a small synthetic list; anything else => Requires Verification.
AUTHORISED_GATEWAY_DOMAINS = {"razorpay.com", "payu.in", "payu.com", "paytm.com", "cashfree.com", "ccavenue.com",
                              "billdesk.com", "instamojo.com", "phonepe.com", "stripe.com", "paypal.com"}
UNAUTHORISED_GATEWAY_DOMAINS = {"fastpay-gateway.test"}  # SYNTHETIC entry for the lab
SUSPICIOUS_TLDS = {"top", "xyz", "icu", "club", "vip", "work", "click", "link", "cyou", "buzz", "sbs", "cfd"}

FLAGS = [  # (no, name, default weight) — blueprint 8.2 expert priors
    (1, "Anonymous transfer requested", 0.5), (2, "Personal account used for a business", 0.5),
    (3, "Unrelated third-party beneficiary", 0.6), (4, "UPI ID inconsistent with the claimed business, or unknown handle", 0.7),
    (5, "Several UPI IDs on one site", 0.4), (6, "Payment through unknown links", 0.4),
    (7, "Suspicious payment gateway", 0.7), (8, "Gateway claimed but not verified on the page", 0.5),
    (9, "Gateway does not match the site's domain or merchant name", 0.5), (10, "Payment page on a suspicious domain", 0.5),
    (11, "Cryptocurrency only", 0.6), (12, "Gift card payment", 0.7), (13, "QR code with an unidentified payee", 0.4),
    (14, "Inconsistent payment mechanisms", 0.3), (15, "Repeated beneficiary changes", 0.5),
    (16, "Payment details shown only in images", 0.3)]

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _b58check(addr: str) -> bytes | None:
    n = 0
    for ch in addr:
        if ch not in B58:
            return None
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else None
    if raw is None:
        return None
    return raw if hashlib.sha256(hashlib.sha256(raw[:-4]).digest()).digest()[:4] == raw[-4:] else None


def _bech32_ok(a: str) -> bool:
    if a.lower() != a and a.upper() != a:
        return False
    a = a.lower()
    pos = a.rfind("1")
    if pos < 1 or pos + 7 > len(a):
        return False
    try:
        data = [BECH.index(c) for c in a[pos + 1:]]
    except ValueError:
        return False
    def polymod(vals):
        gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]
        chk = 1
        for v in vals:
            b = chk >> 25
            chk = (chk & 0x1ffffff) << 5 ^ v
            for i in range(5):
                chk ^= gen[i] if (b >> i) & 1 else 0
        return chk
    hrp = [ord(x) >> 5 for x in a[:pos]] + [0] + [ord(x) & 31 for x in a[:pos]]
    return polymod(hrp + data) in (1, 0x2bc830a3)


def find_crypto(text: str) -> list[dict]:
    out = []
    for m in re.finditer(r"\b(bc1[a-z0-9]{20,70}|[13][1-9A-HJ-NP-Za-km-z]{25,34}|T[1-9A-HJ-NP-Za-km-z]{33}|0x[a-fA-F0-9]{40})\b", text):
        a = m.group(1)
        if a.startswith("bc1") and _bech32_ok(a):
            out.append({"chain": "BTC", "address": a, "checksum": "valid"})
        elif a.startswith("0x"):
            out.append({"chain": "ETH/EVM", "address": a, "checksum": "format-only (EIP-55 not verified)"})
        elif a[0] in "13" and _b58check(a):
            out.append({"chain": "BTC", "address": a, "checksum": "valid"})
        elif a[0] == "T" and _b58check(a):
            out.append({"chain": "TRON", "address": a, "checksum": "valid"})
    return out


def decode_qr(png_or_jpg: bytes) -> list[str]:
    """Decode a QR image to text. The payload is treated as untrusted text, never followed."""
    try:
        import io
        import zxingcpp
        from PIL import Image
        im = Image.open(io.BytesIO(png_or_jpg)).convert("RGB")
        return [r.text for r in zxingcpp.read_barcodes(im) if r.text]
    except Exception:
        return []


@dataclass
class Detected:
    mode: str
    identifier: str = ""
    gateway: str = ""
    gateway_domain: str = ""
    beneficiary: str = ""
    method: str = ""
    confidence: float = 1.0
    in_image: bool = False
    note: str = ""
    extra: dict = field(default_factory=dict)


def _tokens(s: str) -> set[str]:
    return {t for t in re.findall(r"[a-z]{4,}", s.lower()) if t not in {"login", "secure", "online", "bank", "pay", "www", "portal", "official", "limited", "india", "services"}}


def brand_tokens(domain: str, title: str) -> set[str]:
    return _tokens(domain.split(".")[0].replace("-", " ")) | _tokens(title)


def detect(analysis: dict, html: str, domain: str, qr_payloads: list[dict] | None = None) -> list[Detected]:
    """qr_payloads: [{'text':..., 'image_url':...}] decoded from page images; undecoded images appear with text=None."""
    text = analysis.get("visible_text", "")
    out: list[Detected] = []
    blob = text + " " + html
    seen = set()
    for m in UPI_RE.finditer(blob):
        v = m.group(0).lower()
        handle = v.split("@")[1]
        ctx = blob[max(0, m.start() - 60):m.end() + 40].lower()
        if v in seen or not (handle in UPI_HANDLES or re.search(r"upi|gpay|phonepe|paytm|pay to|vpa|bhim", ctx)):
            continue
        if re.search(r"[a-z0-9._-]+@[a-z0-9-]+\.[a-z]{2,}", blob[m.start():m.end() + 6]) and handle not in UPI_HANDLES:
            continue
        seen.add(v)
        bn = re.search(r"(?i)(?:name|beneficiary|payee|a/c name)\s*[:\-]\s*([A-Za-z][A-Za-z .&']{3,60})", blob[max(0, m.start() - 120):m.end() + 120])
        out.append(Detected("UPI", v, method="regex+context", confidence=1.0 if handle in UPI_HANDLES else 0.75,
                            beneficiary=bn.group(1).strip() if bn else "",
                            note="" if handle in UPI_HANDLES else "unknown handle"))
    for m in re.finditer(r"(?i)upi://pay\?[^\s<>\"']+", blob):
        q = parse_qs(urlsplit(m.group(0)).query)
        pa = (q.get("pa") or [""])[0].lower()
        out.append(Detected("UPI_DEEPLINK", pa, beneficiary=(q.get("pn") or [""])[0], method="upi:// parameter parse",
                            extra={"params": {k: v[0] for k, v in q.items()}, "followed": False}))
        if pa and pa not in seen:
            seen.add(pa)
            out.append(Detected("UPI", pa, beneficiary=(q.get("pn") or [""])[0], method="upi:// parameter parse"))
    for q in (qr_payloads or []):
        t = q.get("text")
        if t is None:
            out.append(Detected("UPI_QR", "", method="QR image present; payload not decoded", confidence=0.4,
                                in_image=True, extra={"image_url": q.get("image_url")}))
            continue
        if t.lower().startswith("upi://"):
            pq = parse_qs(urlsplit(t).query)
            pa = (pq.get("pa") or [""])[0].lower()
            out.append(Detected("UPI_QR", pa, beneficiary=(pq.get("pn") or [""])[0], method="QR decode (zxing-cpp); payload not followed",
                                confidence=0.9, in_image=True, extra={"payload": t[:500], "image_url": q.get("image_url")}))
            if pa and pa not in seen:
                seen.add(pa)
                out.append(Detected("UPI", pa, beneficiary=(pq.get("pn") or [""])[0], method="QR decode", confidence=0.9, in_image=True))
        else:
            out.append(Detected("OTHER", t[:200], method="QR decode (non-UPI payload; not followed)", confidence=0.9, in_image=True))
    for m in re.finditer(r"(?i)(?:a/?c(?:count)?\.?\s*(?:no\.?|number)?|acc(?:ount)?\s*(?:no\.?|number))\s*[:\-]?\s*(\d{9,18})", blob):
        ifsc = re.search(r"\b([A-Z]{4}0[A-Z0-9]{6})\b", blob[max(0, m.start() - 150):m.end() + 200])
        bn = re.search(r"(?i)(?:a/c name|account name|beneficiary|name)\s*[:\-]\s*([A-Za-z][A-Za-z .&']{3,60})", blob[max(0, m.start() - 150):m.end() + 200])
        out.append(Detected("BANK_ACCOUNT", f"{m.group(1)}|{ifsc.group(1) if ifsc else ''}", method="context-word account pattern",
                            beneficiary=bn.group(1).strip() if bn else "", confidence=0.9 if ifsc else 0.7))
    for kw, mode in [("imps", "IMPS"), ("neft", "NEFT"), ("rtgs", "RTGS")]:
        if re.search(rf"(?i)\b{kw}\b", text):
            out.append(Detected(mode, method="keyword", confidence=0.6))
    for f in analysis.get("forms", []):
        if f.get("has_card_fields"):
            out.append(Detected("CARD_FORM", method="card-entry form detected (values never stored)", confidence=0.95,
                                extra={"form_action": f["action"], "form_signature": f["signature"]}))
    if re.search(r"(?i)net ?banking|internet banking", text):
        out.append(Detected("NET_BANKING", method="keyword", confidence=0.6))
    if re.search(r"(?i)\b(?:paytm wallet|mobikwik|freecharge|amazon pay balance|wallet)\b", text):
        out.append(Detected("WALLET", method="keyword", confidence=0.5))
    for c in find_crypto(blob):
        out.append(Detected("CRYPTO", c["address"], method=f"address pattern; checksum {c['checksum']}", confidence=0.9 if c["checksum"] == "valid" else 0.6,
                            extra={"chain": c["chain"]}))
    if re.search(r"(?i)\b(?:usdt|bitcoin|btc|crypto(?:currency)?)\b[^.]{0,40}(?:deposit|pay|send|transfer)", text) and not any(d.mode == "CRYPTO" for d in out):
        out.append(Detected("CRYPTO", method="keyword (no valid address found)", confidence=0.4))
    if re.search(r"(?i)gift ?card|google play (?:card|code)|itunes|amazon (?:gift|voucher)|steam card|voucher code", text):
        out.append(Detected("GIFT_CARD", method="keyword", confidence=0.7))
    if re.search(r"(?i)western union|swift|paypal|wise\.com|international (?:payment|transfer)", text):
        out.append(Detected("INTERNATIONAL", method="keyword", confidence=0.5))
    host = domain
    for name, g in analysis.get("gateways_seen", {}).items():
        out.append(Detected("GATEWAY", gateway=name, gateway_domain=g["domain"], method=f"{g['via']} signature", extra={"url": g["url"]}))
    for f in analysis.get("forms", []):
        a = (urlsplit(f["action"]).hostname or "").lower()
        if a and a != host and not any(d.gateway_domain == a for d in out):
            out.append(Detected("PAYMENT_LINK", identifier=f["action"], gateway_domain=a, method="form action to external host",
                                extra={"kind": "form"}, confidence=0.7))
    for m in re.finditer(r'(?i)href=["\']([^"\']+)["\']', html):
        u = m.group(1)
        h = (urlsplit(u).hostname or "").lower()
        if h and h != host and re.search(r"(?i)pay|checkout|upi|collect|invest|deposit", u) and not any(d.identifier == u for d in out):
            out.append(Detected("PAYMENT_LINK", identifier=u, gateway_domain=h, method="anchor to external payment-like URL", confidence=0.7,
                                extra={"kind": "anchor"}))
    if not out and re.search(r"(?i)\b(?:pay|payment|deposit|invest)\b", text):
        pass  # payment wording without a detectable method: left for the officer; not an assumed low risk
    return out


def gateway_indicator(detected: list[Detected]) -> tuple[str, str]:
    gws = [d for d in detected if d.gateway_domain and d.mode in ("GATEWAY",)]
    if not gws:
        return "Requires Verification", "No gateway identified on the page; the answer is not established."
    for g in gws:
        if any(g.gateway_domain == d or g.gateway_domain.endswith("." + d) for d in UNAUTHORISED_GATEWAY_DOMAINS):
            return "Yes", f"{g.gateway_domain} appears on the configured unauthorised-gateway list (synthetic seed in Stage 1)."
    if all(any(g.gateway_domain == d or g.gateway_domain.endswith("." + d) for d in AUTHORISED_GATEWAY_DOMAINS) for g in gws):
        return "No", "Gateway domain(s) match the configured authorised list. (Configured list; not an official RBI check.)"
    return "Requires Verification", "Gateway is not on the configured authorised list. Unfamiliar does not mean unauthorised."


def evaluate_flags(detected: list[Detected], analysis: dict, domain: str, title: str, weights: dict[int, float] | None = None,
                   prior_identifier_sets: list[set[str]] | None = None, blacklisted_domains: set[str] | None = None) -> list[dict]:
    """Returns one dict per flag with state in TRIGGERED / NOT_TRIGGERED / NOT_APPLICABLE / NOT_ASSESSED."""
    w = {no: wt for no, _, wt in FLAGS}
    w.update(weights or {})
    text = analysis.get("visible_text", "")
    brand = brand_tokens(domain, title)
    upis = [d for d in detected if d.mode == "UPI"]
    upi_ids = sorted({d.identifier for d in upis if d.identifier})
    modes = {d.mode for d in detected}
    pay_modes = modes - {"PAYMENT_LINK"} or modes
    any_payment = bool(detected)
    qrs = [d for d in detected if d.mode == "UPI_QR"]
    gws = [d for d in detected if d.mode == "GATEWAY"]
    links = [d for d in detected if d.mode == "PAYMENT_LINK"]
    res = {}

    def put(no, state, reason, conf=1.0):
        res[no] = {"flag_no": no, "name": FLAGS[no - 1][1], "weight": w[no], "state": state, "reason": reason, "confidence": conf}

    # 1
    anon = re.search(r"(?i)(?:don'?t|do not|never)\s+(?:share|tell|mention)[^.]{0,40}(?:payment|transfer|anyone)|no receipt|anonymous(?:ly)?|send (?:it )?to (?:this )?personal", text)
    if not any_payment:
        put(1, "NOT_APPLICABLE", "No payment method detected.")
    elif anon or (upis and not gws and not any(d.beneficiary for d in upis)):
        put(1, "TRIGGERED", "Transfer to an individual identifier with no named merchant/beneficiary" + (f" ('{anon.group(0)}')" if anon else "") + ".", 0.7 if not anon else 0.85)
    else:
        put(1, "NOT_TRIGGERED", "Beneficiary information or a gateway is presented.")
    # 2/3/4/5
    corp = re.search(r"(?i)\b(?:pvt\.?|private|ltd|limited|llp|inc|bank|corporation)\b", text + " " + title)
    if not upis and not any(d.mode == "BANK_ACCOUNT" for d in detected):
        for n in (2,):
            put(n, "NOT_APPLICABLE", "No UPI or bank-account beneficiary detected.")
    else:
        personal = [d for d in upis if re.fullmatch(r"\d{10}", d.identifier.split("@")[0]) or re.fullmatch(r"[a-z]+\.?[a-z]*\d{0,4}", d.identifier.split("@")[0]) and not (_tokens(d.identifier.split("@")[0]) & brand)]
        if corp and personal:
            put(2, "TRIGGERED", f"Business presentation with personal-style identifier(s): {', '.join(d.identifier for d in personal)}.", 0.75)
        else:
            put(2, "NOT_TRIGGERED", "No personal-style identifier presented as a business, or no business presentation.")
    benef = [d for d in detected if d.beneficiary]
    if not benef:
        put(3, "NOT_APPLICABLE", "No beneficiary name is displayed on the page.")
    else:
        unrelated = [d for d in benef if not (_tokens(d.beneficiary) & brand)]
        put(3, "TRIGGERED" if unrelated else "NOT_TRIGGERED",
            (f"Beneficiary '{unrelated[0].beneficiary}' shares no name token with the site brand/domain." if unrelated else "Beneficiary name matches the site brand."), 0.7)
    if not upis:
        put(4, "NOT_APPLICABLE", "No UPI ID detected.")
    else:
        bad = []
        for d in upis:
            lp, h = d.identifier.split("@")
            if h not in UPI_HANDLES:
                bad.append(f"{d.identifier} (unknown handle '{h}')")
            elif not (_tokens(lp) & brand):
                bad.append(f"{d.identifier} (identifier does not reflect the claimed business)")
        put(4, "TRIGGERED" if bad else "NOT_TRIGGERED", "; ".join(bad) if bad else "UPI handle known and identifier consistent with the brand.", 0.8)
    put(5, "TRIGGERED" if len(upi_ids) > 1 else ("NOT_TRIGGERED" if upi_ids else "NOT_APPLICABLE"),
        f"{len(upi_ids)} distinct UPI IDs: {', '.join(upi_ids)}" if len(upi_ids) > 1 else ("Single UPI ID." if upi_ids else "No UPI ID detected."))
    # 6
    unknown_links = [d for d in links if not any(d.gateway_domain == g or d.gateway_domain.endswith("." + g) for g in AUTHORISED_GATEWAY_DOMAINS)]
    if not links:
        put(6, "NOT_APPLICABLE", "No external payment links detected.")
    else:
        put(6, "TRIGGERED" if unknown_links else "NOT_TRIGGERED",
            ("Payment link(s) to unrecognised host(s): " + ", ".join(sorted({d.gateway_domain for d in unknown_links}))) if unknown_links else "Payment links go to recognised gateways.", 0.7)
    # 7 — never asserted merely because unfamiliar
    if not gws:
        put(7, "NOT_APPLICABLE", "No gateway detected.")
    else:
        ind, why = gateway_indicator(detected)
        put(7, "TRIGGERED" if ind == "Yes" else ("NOT_TRIGGERED" if ind == "No" else "NOT_ASSESSED"), why, 0.9)
    # 8
    claimed = re.findall(r"(?i)\b(razorpay|payu|paytm|cashfree|ccavenue|billdesk|instamojo|phonepe|stripe|paypal)\b[^.]{0,30}(?:secure|powered|verified|protected|gateway)|(?:secured|powered|protected) by\s+(razorpay|payu|paytm|cashfree|ccavenue|billdesk|instamojo|phonepe|stripe|paypal)", text)
    claimed = {a.lower() or b.lower() for a, b in claimed}
    if not claimed:
        put(8, "NOT_APPLICABLE", "No gateway claim in page text.")
    else:
        observed = {d.gateway.lower() for d in gws}
        missing = [c for c in claimed if not any(c in o for o in observed)]
        put(8, "TRIGGERED" if missing else "NOT_TRIGGERED",
            (f"Page claims {', '.join(missing)} but no matching script/frame/link was observed.") if missing else "Claimed gateway observed on the page.", 0.8)
    # 9
    mism = []
    for d in links + gws:
        g = d.gateway_domain
        for claim in claimed:
            if g and claim in g and not any(g == a or g.endswith("." + a) for a in AUTHORISED_GATEWAY_DOMAINS):
                mism.append(f"{g} imitates claimed gateway '{claim}'")
    for d in detected:
        pn = d.extra.get("params", {}).get("pn") if d.mode == "UPI_DEEPLINK" else ""
        if pn and not (_tokens(pn) & brand):
            mism.append(f"UPI payee name '{pn}' differs from the site's brand")
    if not (links or gws or any(d.mode == "UPI_DEEPLINK" for d in detected)):
        put(9, "NOT_APPLICABLE", "No gateway/payment link/UPI link to compare.")
    else:
        put(9, "TRIGGERED" if mism else "NOT_TRIGGERED", "; ".join(mism) if mism else "Gateway/merchant naming consistent.", 0.75)
    # 10
    hosts = {d.gateway_domain for d in links + gws if d.gateway_domain} | ({domain} if any(d.mode == "CARD_FORM" for d in detected) else set())
    if not hosts:
        put(10, "NOT_APPLICABLE", "No separate payment host or card form detected.")
    else:
        sus = []
        for h in sorted(hosts):
            tld = h.rsplit(".", 1)[-1]
            official = any(h == a or h.endswith("." + a) for a in AUTHORISED_GATEWAY_DOMAINS)
            if official:
                continue
            if h.startswith("xn--") or ".xn--" in h:
                sus.append(f"{h} (punycode)")
            elif tld in SUSPICIOUS_TLDS:
                sus.append(f"{h} (high-abuse TLD .{tld})")
            elif blacklisted_domains and h in blacklisted_domains:
                sus.append(f"{h} (on local blacklist intelligence)")
        put(10, "TRIGGERED" if sus else "NOT_TRIGGERED", "; ".join(sus) if sus else "Payment host(s) not flagged by configured intelligence.", 0.7)
    # 11
    if not any_payment:
        put(11, "NOT_APPLICABLE", "No payment method detected.")
    else:
        put(11, "TRIGGERED" if pay_modes == {"CRYPTO"} else "NOT_TRIGGERED",
            "Cryptocurrency is the only payment mechanism offered." if pay_modes == {"CRYPTO"} else "Other mechanisms are offered.")
    # 12
    put(12, "TRIGGERED" if "GIFT_CARD" in modes else ("NOT_TRIGGERED" if any_payment else "NOT_APPLICABLE"),
        "Gift card / voucher payment mentioned." if "GIFT_CARD" in modes else ("No gift card payment." if any_payment else "No payment method detected."), 0.7)
    # 13
    if not qrs:
        put(13, "NOT_APPLICABLE", "No payment QR code detected.")
    else:
        und = [q for q in qrs if not q.identifier or not q.beneficiary]
        put(13, "TRIGGERED" if und else "NOT_TRIGGERED", f"{len(und)} QR code(s) with no decoded payee {'name' if any(q.identifier for q in und) else 'identifier'}." if und else "QR payee decoded and named.", 0.6)
    # 14
    kinds = {("UPI" if m in ("UPI", "UPI_DEEPLINK", "UPI_QR") else m) for m in pay_modes} - {"IMPS", "NEFT", "RTGS", "PAYMENT_LINK"}
    if not any_payment:
        put(14, "NOT_APPLICABLE", "No payment method detected.")
    else:
        incons = len(kinds) >= 3 or ("GATEWAY" in kinds and "UPI" in kinds and any(re.fullmatch(r"\d{10}", d.identifier.split("@")[0]) for d in upis))
        put(14, "TRIGGERED" if incons else "NOT_TRIGGERED", f"Unrelated mechanisms offered together: {', '.join(sorted(kinds))}." if incons else "Mechanisms are coherent.", 0.6)
    # 15 needs more than one observation
    cur = {d.identifier for d in detected if d.mode in ("UPI", "BANK_ACCOUNT", "CRYPTO") and d.identifier}
    if not prior_identifier_sets:
        put(15, "NOT_ASSESSED", "Only one observation available; beneficiary change cannot be assessed.")
    else:
        changed = [p for p in prior_identifier_sets if p and cur and p != cur]
        put(15, "TRIGGERED" if changed else "NOT_TRIGGERED",
            f"Beneficiary identifiers differ from earlier observation ({', '.join(sorted(changed[0] ^ cur))})." if changed else "Identifiers unchanged across observations.", 0.9)
    # 16
    img_only = [d for d in detected if d.in_image]
    textual = [d for d in detected if not d.in_image and d.mode in ("UPI", "BANK_ACCOUNT", "CRYPTO")]
    if not img_only and not any(i.get("alt") and re.search(r"(?i)qr|scan|pay", i["alt"]) for i in analysis.get("images", [])):
        put(16, "NOT_APPLICABLE", "No payment-related images detected.")
    else:
        put(16, "TRIGGERED" if not textual else "NOT_TRIGGERED",
            "Payment details appear only in images; none in page text." if not textual else "Payment details are also present as text.", 0.5)
    return [res[i] for i in range(1, 17)]


def red_flag_stats(flags: list[dict]) -> dict:
    trig = sum(1 for f in flags if f["state"] == "TRIGGERED")
    applicable = sum(1 for f in flags if f["state"] in ("TRIGGERED", "NOT_TRIGGERED"))
    pct = round(trig / applicable * 100, 1) if applicable else None  # None = not assessable, never 0
    return {"triggered": trig, "applicable": applicable, "percentage": pct,
            "not_assessed": sum(1 for f in flags if f["state"] == "NOT_ASSESSED"),
            "not_applicable": sum(1 for f in flags if f["state"] == "NOT_APPLICABLE")}


def payment_score(flags: list[dict]) -> float | None:
    assessed = [f for f in flags if f["state"] in ("TRIGGERED", "NOT_TRIGGERED")]
    if not assessed:
        return None
    prod = 1.0
    for f in flags:
        if f["state"] == "TRIGGERED":
            prod *= 1 - f["weight"] * f["confidence"]
    return round(100 * (1 - prod), 1)
