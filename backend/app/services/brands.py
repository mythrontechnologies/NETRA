"""Protected brands and lookalike detection (C2 reactive checks). Brand list is configuration, not a verdict."""
from __future__ import annotations

import re
import unicodedata

# kind: bank | gov | finance | other. official domains are the only domains treated as the brand's own.
BRANDS = [
    {"name": "Kaveri Bank (synthetic)", "tokens": ["kaveri", "kaveribank"], "official": ["kaveribank.test"], "kind": "bank", "synthetic": True},
    {"name": "Marina Wealth (synthetic)", "tokens": ["marina", "marinawealth"], "official": ["marinawealth.test"], "kind": "finance", "synthetic": True},
    {"name": "State Bank of India", "tokens": ["sbi", "statebankofindia"], "official": ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"], "kind": "bank"},
    {"name": "HDFC Bank", "tokens": ["hdfc", "hdfcbank"], "official": ["hdfcbank.com", "hdfcbank.bank.in"], "kind": "bank"},
    {"name": "ICICI Bank", "tokens": ["icici", "icicibank"], "official": ["icicibank.com"], "kind": "bank"},
    {"name": "Axis Bank", "tokens": ["axisbank"], "official": ["axisbank.com"], "kind": "bank"},
    {"name": "Indian Overseas Bank", "tokens": ["iob", "indianoverseasbank"], "official": ["iob.in"], "kind": "bank"},
    {"name": "Canara Bank", "tokens": ["canarabank"], "official": ["canarabank.com"], "kind": "bank"},
    {"name": "Income Tax Department", "tokens": ["incometax", "incometaxindia"], "official": ["incometax.gov.in"], "kind": "gov"},
    {"name": "Reserve Bank of India", "tokens": ["rbi"], "official": ["rbi.org.in"], "kind": "gov"},
    {"name": "UIDAI / Aadhaar", "tokens": ["uidai", "aadhaar"], "official": ["uidai.gov.in"], "kind": "gov"},
    {"name": "EPFO", "tokens": ["epfo"], "official": ["epfindia.gov.in", "epfo.gov.in"], "kind": "gov"},
]
HOMOGLYPH = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "@": "a", "$": "s", "|": "l", "!": "i"})
SUSPICIOUS_WORDS = {"kyc", "login", "secure", "verify", "update", "reward", "claim", "refund", "netbanking"}
SUSPICIOUS_TLDS = {"top", "xyz", "icu", "club", "vip", "work", "click", "link", "cyou", "buzz", "sbs", "cfd", "shop", "online", "site"}


def lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def skeleton(s: str) -> str:
    s = unicodedata.normalize("NFKC", s).lower()
    return re.sub(r"[^a-z0-9]", "", s.translate(HOMOGLYPH))


def unicode_lookalike(host: str) -> dict | None:
    if host.startswith("xn--") or ".xn--" in host:
        return {"kind": "punycode", "detail": "Punycode (IDN) label present"}
    if any(ord(c) > 127 for c in host):
        scripts = {unicodedata.name(c, "?").split()[0] for c in host if c.isalpha()}
        if len(scripts) > 1:
            return {"kind": "mixed-script", "detail": f"Mixed scripts: {sorted(scripts)}"}
    return None


def check_domain(host: str) -> list[dict]:
    """Returns brand-lookalike findings for a hostname (purely lexical)."""
    host = host.lower()
    labels = host.split(".")
    reg = ".".join(labels[-2:]) if len(labels) >= 2 else host
    if host.endswith(".gov.in") or host.endswith(".nic.in") or host.endswith(".bank.in"):
        return []
    res = []
    body = skeleton(".".join(labels[:-1]))
    for b in BRANDS:
        if any(host == o or host.endswith("." + o) for o in b["official"]):
            continue
        for t in b["tokens"]:
            if t in body:
                extras = [w for w in SUSPICIOUS_WORDS if w in body]
                res.append({"brand": b["name"], "kind": b["kind"], "match": "brand token inside domain",
                            "token": t, "suspicious_words": extras, "synthetic": b.get("synthetic", False)})
                break
        else:
            first = skeleton(labels[-2]) if len(labels) >= 2 else body
            for t in b["tokens"]:
                if len(t) >= 5 and 0 < lev(first, t) <= 2:
                    res.append({"brand": b["name"], "kind": b["kind"], "match": f"typosquat (edit distance {lev(first, t)})",
                                "token": t, "suspicious_words": [], "synthetic": b.get("synthetic", False)})
                    break
    return res


def tld(host: str) -> str:
    return host.rsplit(".", 1)[-1]
