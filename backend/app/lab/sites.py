"""SYNTHETIC controlled lab websites. Every domain is a fictional `.test` name; nothing here is a real entity.
The lab is served by the NETRA backend itself, selected by Host header, and is the ONLY thing '.test' hostnames
can ever resolve to (see services/ssrf.py)."""
from __future__ import annotations

import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ..config import get_settings

BANNER = "<!-- SYNTHETIC NETRA LAB PAGE: fictional brand, no real organisation -->"

LAB_META = {  # DNS / registration / TLS fixtures served by the LAB connector (clearly labelled synthetic)
    "marina-wealth-kyc.test": {"registrar": "Lab Registrar A (SYNTHETIC)", "age_days": 21, "expires": "2027-12-01",
        "ns": ["ns1.cheapdns.test", "ns2.cheapdns.test"], "mx": [], "ips": {1: ["203.0.113.10"], 2: ["203.0.113.77"]},
        "asn": "AS64500 (documentation ASN)", "hosting": "BudgetHost Lab (free tier)", "cdn": "none",
        "tls": {1: {"issuer": "Lab Free CA", "serial": "A1", "not_before": "2026-12-02", "not_after": "2027-03-02", "self_signed": False},
                2: {"issuer": "Lab Free CA", "serial": "B7", "not_before": "2026-12-20", "not_after": "2027-03-20", "self_signed": False}}},
    "marina-wealth-kyc-2.test": {"registrar": "Lab Registrar A (SYNTHETIC)", "age_days": 17, "expires": "2027-12-05",
        "ns": ["ns1.cheapdns.test", "ns2.cheapdns.test"], "mx": [], "ips": {1: ["203.0.113.10"]},
        "asn": "AS64500 (documentation ASN)", "hosting": "BudgetHost Lab (free tier)", "cdn": "none",
        "tls": {1: {"issuer": "Lab Free CA", "serial": "A2", "not_before": "2026-12-06", "not_after": "2027-03-06", "self_signed": False}}},
    "marinawealth.test": {"registrar": "Lab Registrar B (SYNTHETIC)", "age_days": 4300, "expires": "2028-03-12",
        "ns": ["ns1.labdns.test"], "mx": ["mx.marinawealth.test"], "ips": {1: ["198.51.100.20"]}, "asn": "AS64501 (documentation ASN)",
        "hosting": "Enterprise Lab Cloud", "cdn": "Lab CDN", "tls": {1: {"issuer": "Lab Extended CA", "serial": "C9", "not_before": "2026-06-01", "not_after": "2027-06-01", "self_signed": False}}},
    "kaveri-bank-login.test": {"registrar": "Lab Registrar C (SYNTHETIC)", "age_days": 7, "expires": "2027-12-15",
        "ns": ["ns1.cheapdns.test"], "mx": [], "ips": {1: ["203.0.113.30"]}, "asn": "AS64502 (documentation ASN)",
        "hosting": "BudgetHost Lab (free tier)", "cdn": "none",
        "tls": {1: {"issuer": "CN=kaveri-bank-login.test", "serial": "S1", "not_before": "2026-12-15", "not_after": "2027-12-15", "self_signed": True}}},
    "kaveribank.test": {"registrar": "Lab Registrar B (SYNTHETIC)", "age_days": 8600, "expires": "2029-05-20",
        "ns": ["ns1.labdns.test", "ns2.labdns.test"], "mx": ["mx.kaveribank.test"], "ips": {1: ["198.51.100.40"]}, "asn": "AS64501 (documentation ASN)",
        "hosting": "Enterprise Lab Cloud", "cdn": "Lab CDN", "tls": {1: {"issuer": "Lab Extended CA", "serial": "D4", "not_before": "2026-09-01", "not_after": "2027-09-01", "self_signed": False}}},
    "growtogether-earn.test": {"registrar": "Lab Registrar A (SYNTHETIC)", "age_days": 32, "expires": "2027-11-20",
        "ns": ["ns1.cheapdns.test"], "mx": [], "ips": {1: ["203.0.113.50"]}, "asn": "AS64500 (documentation ASN)",
        "hosting": "BudgetHost Lab (free tier)", "cdn": "none",
        "tls": {1: {"issuer": "Lab Free CA", "serial": "E5", "not_before": "2026-11-21", "not_after": "2027-02-21", "self_signed": False}}},
    "growtogether-legit.test": {"registrar": "Lab Registrar B (SYNTHETIC)", "age_days": 3800, "expires": "2028-08-01",
        "ns": ["ns1.labdns.test"], "mx": ["mx.growtogether-legit.test"], "ips": {1: ["198.51.100.60"]}, "asn": "AS64501 (documentation ASN)",
        "hosting": "Enterprise Lab Cloud", "cdn": "Lab CDN", "tls": {1: {"issuer": "Lab Extended CA", "serial": "F6", "not_before": "2026-08-01", "not_after": "2027-08-01", "self_signed": False}}},
    "quickloan-demo.test": {"registrar": "Lab Registrar C (SYNTHETIC)", "age_days": 82, "expires": "2027-10-01",
        "ns": ["ns1.cheapdns.test"], "mx": [], "ips": {1: ["203.0.113.70"]}, "asn": "AS64502 (documentation ASN)",
        "hosting": "BudgetHost Lab (free tier)", "cdn": "none", "tls": {1: {"issuer": "Lab Free CA", "serial": "G7", "not_before": "2026-10-02", "not_after": "2027-01-02", "self_signed": False}}},
}

_STATE_FILE = lambda: Path(get_settings().evidence_dir).parent / "lab_state.json"  # noqa: E731


def get_state() -> dict:
    try:
        return json.loads(_STATE_FILE().read_text())
    except Exception:
        return {}


def set_variant(host: str, variant: int) -> dict:
    if host not in LAB_META:
        raise KeyError(host)
    st = get_state()
    st[host] = int(variant)
    _STATE_FILE().parent.mkdir(parents=True, exist_ok=True)
    _STATE_FILE().write_text(json.dumps(st))
    return st


def variant(host: str) -> int:
    return get_state().get(host, 1)


def lab_dns(host: str) -> dict | None:
    m = LAB_META.get(host)
    if not m:
        return None
    v = variant(host)
    ips = m["ips"].get(v) or m["ips"][1]
    tls = m["tls"].get(v) or m["tls"][1]
    return {"A": ips, "AAAA": [], "NS": m["ns"], "MX": m["mx"], "registrar": m["registrar"], "created": (datetime.now(timezone.utc) - timedelta(days=m["age_days"])).date().isoformat(),
            "expires": m["expires"], "asn": m["asn"], "hosting": m["hosting"], "cdn": m["cdn"], "tls": tls, "variant": v}


def qr_png(payload: str) -> bytes:
    import qrcode
    img = qrcode.make(payload, box_size=6, border=2)
    b = io.BytesIO()
    img.save(b, format="PNG")
    return b.getvalue()


def _page(title: str, body: str, head: str = "", scripts: str = "") -> str:
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'>{BANNER}<title>{title}</title>"
            f"<link rel='icon' href='/favicon.ico'><style>body{{font-family:sans-serif;margin:0}}header{{background:#123;color:#fff;padding:12px 24px}}"
            f"main{{padding:24px;max-width:860px;margin:auto}}.btn{{background:#c40;color:#fff;padding:8px 16px;border:0}}.qr{{width:180px}}</style>{head}</head>"
            f"<body><header class='site-header'><b>{title}</b></header><main class='site-main'>{body}</main>{scripts}"
            f"<footer style='padding:12px;text-align:center;font-size:11px;color:#777'>SYNTHETIC LAB PAGE — fictional</footer></body></html>")


MARINA_TEMPLATE_HEAD = "<script>/* tracker */ var _ga='G-MARINA0001';</script>"


def _marina(host: str, v: int) -> str:
    upi = "9876543210@ybl" if v == 1 else "marina.collect@oksbi"
    extra = "" if v == 1 else "<p class='notice'>NEW: Platinum plan — minimum deposit of ₹5,000, double your money in 20 days!</p>"
    sibling = host.endswith("-2.test")
    heading = "Marina Wealth Premier Trading" if not sibling else "Marina Wealth Premier Trading Club"
    qr = f"upi://pay?pa={upi}&pn=Ramesh%20Traders&cu=INR" if v == 1 else f"upi://pay?pa={upi}&pn=Marina%20Wealth&cu=INR"
    body = f"""<h1 class='hero'>{heading}</h1>
<p class='lead'>Guaranteed returns of 40% monthly. SEBI approved partner. Invest today, withdraw daily!</p>
<p>Minimum deposit of ₹1,000. Refer friends and earn commission on every member you recruit. KYC will expire — update KYC immediately or account will be blocked.</p>
{extra}
<form action='/register' method='post' class='kyc-form'><input name='fullname' placeholder='Full name'><input name='mobile' placeholder='Mobile'>
<input name='pan' placeholder='PAN'><input type='password' name='pin' placeholder='Create PIN'><button class='btn'>Complete KYC</button></form>
<section class='pay'><h2>Deposit now</h2><p>Secured by Razorpay. Pay to UPI ID: <b>{upi}</b> (UPI) — Name: Ramesh Traders</p>
<p>Alternate UPI: marina.help@paytm</p>
<img class='qr' alt='Scan QR to pay' src='/qr.png'>
<p>Or <a href='http://fastpay-gateway.test/checkout?m=marina'>pay via FastPay secure link</a></p></section>
<p>Contact: support@marina-wealth-kyc.test, +91 98765 43210. Telegram: <a href='https://t.me/marinavip'>t.me/marinavip</a></p>"""
    return _page(heading, body, head=MARINA_TEMPLATE_HEAD), qr


def render(host: str, path: str) -> tuple[int, dict, bytes] | None:
    """Returns (status, headers, body) for a lab host, or None if the host is unknown."""
    v = variant(host)
    H = {"content-type": "text/html; charset=utf-8"}
    if path == "/favicon.ico":
        icon = (b"\x89PNG\r\n\x1a\n" + (b"MARINA" if host.startswith("marina") else host.encode()))
        return 200, {"content-type": "image/x-icon"}, icon
    if host in ("marina-wealth-kyc.test", "marina-wealth-kyc-2.test"):
        page, qrpayload = _marina(host, v)
        if path == "/qr.png":
            return 200, {"content-type": "image/png"}, qr_png(qrpayload)
        return 200, H, page.encode()
    if host == "marinawealth.test":
        body = """<h1>Marina Wealth Advisors Pvt Ltd</h1><p>Registered investment adviser (fictional). Investments are subject to market risk;
returns are not guaranteed. Read all scheme documents carefully.</p><p>Contact: care@marinawealth.test</p>
<form action='/login' method='post'><input type='hidden' name='csrf_token' value='x'><input name='client_id'><input type='password' name='password'><button>Sign in</button></form>
<p>Pay fees online via <a href='https://checkout.razorpay.com/v1/checkout.js'>Razorpay</a> — Merchant: Marina Wealth Advisors Pvt Ltd</p>
<script src='https://checkout.razorpay.com/v1/checkout.js'></script>"""
        return 200, H, _page("Marina Wealth Advisors", body).encode()
    if host == "kaveri-bank-login.test":
        body = """<h1>Kaveri Bank NetBanking</h1><p>Your KYC will expire today. Update KYC immediately or your account will be blocked.</p>
<form action='https://secure-kvb-verify.test/submit' method='post'><input name='customer_id' placeholder='Customer ID'>
<input type='password' name='password' placeholder='Password'><input name='otp' placeholder='OTP'><button class='btn'>Login</button></form>
<p>Verification fee ₹10: <a href='upi://pay?pa=kaveri.verify@ybl&pn=Kaveri%20Verification&am=10'>pay by UPI</a> — UPI ID kaveri.verify@ybl</p>"""
        return 200, H, _page("Kaveri Bank NetBanking", body).encode()
    if host == "kaveribank.test":
        body = """<h1>Kaveri Bank</h1><p>Welcome to Kaveri Bank (fictional). We never ask for your password or OTP over phone or email.</p>
<form action='/netbanking/login' method='post'><input type='hidden' name='csrf_token' value='abc'><input name='customer_id'><input type='password' name='password'><button>Login</button></form>"""
        return 200, H, _page("Kaveri Bank", body).encode()
    if host == "growtogether-earn.test":
        body = """<h1>GrowTogether Earn Club</h1><p>Join now and earn commission by recruiting members. Refer 3 friends and earn ₹3,000 bonus.
Complete simple tasks, like and subscribe to earn daily. Guaranteed income!</p>
<p>Joining fee ₹2,999 — transfer to Account No: 123456789012 IFSC: HDFC0001234 Account Name: Ramesh Traders. Don't share this payment with anyone.</p>
<p>Alternatively pay with gift card code or USDT: TXYZ-not-a-real-address.</p><p>WhatsApp +91 90000 11111</p>"""
        return 200, H, _page("GrowTogether Earn Club", body).encode()
    if host == "growtogether-legit.test":
        body = """<h1>GrowTogether Products Pvt Ltd</h1><p>Registered direct-selling company (fictional). Income depends on product sales; no income is guaranteed.
Customers may refer a friend and receive a discount coupon.</p><p>Checkout is processed by Razorpay. Merchant: GrowTogether Products Pvt Ltd.</p>
<script src='https://checkout.razorpay.com/v1/checkout.js'></script>"""
        return 200, H, _page("GrowTogether Products", body).encode()
    if host == "quickloan-demo.test":
        if path == "/captcha":
            return 200, H, _page("QuickLoan", "<p>Please verify.</p><div class='g-recaptcha' data-sitekey='x'></div>", scripts="<script src='https://www.google.com/recaptcha/api.js'></script>").encode()
        if path == "/forbidden":
            return 403, H, b"<html><body>Forbidden</body></html>"
        if path == "/limited":
            return 429, {**H, "retry-after": "120"}, b"<html><body>Too many requests</body></html>"
        if path == "/auth":
            return 401, H, b"<html><body>Sign in required</body></html>"
        if path == "/suspended":
            return 200, H, b"<html><body><h1>This account has been suspended</h1></body></html>"
        if path == "/parked":
            return 200, H, b"<html><body><h1>This domain is parked</h1><p>Buy this domain.</p></body></html>"
        if path == "/app.apk":
            return 200, {"content-type": "application/vnd.android.package-archive", "content-disposition": "attachment; filename=app.apk"}, b"PK\x03\x04FAKE-SYNTHETIC-APK"
        if path == "/loop":
            return 302, {"location": "/loop2"}, b""
        if path == "/loop2":
            return 302, {"location": "/loop"}, b""
        if path == "/to-private":
            return 302, {"location": "http://169.254.169.254/latest/meta-data/"}, b""
        if path == "/hop":
            return 302, {"location": "/captcha"}, b""
        body = "<h1>QuickLoan Demo</h1><p>Instant loans. Pay processing fee ₹499 to UPI quickloan.fee@ybl before disbursal.</p>"
        return 200, H, _page("QuickLoan Demo", body).encode()
    return None
