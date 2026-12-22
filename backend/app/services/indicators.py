"""Builds the risk-engine indicator list from a capture and its context. Each indicator carries its evidence
family and the underlying observation key so the engine can apply independence and de-duplication rules."""
from __future__ import annotations

import re

from . import risk
from .brands import SUSPICIOUS_TLDS, SUSPICIOUS_WORDS, check_domain, unicode_lookalike
from .risk import CONTEXTUAL, DIRECT, FIRED, NOT_ASSESSED, NOT_FIRED, WEAK, Ind

CONTENT_STATES = {"OK_CONTENT", "CAPTCHA_WIDGET", "LOGIN_REQUIRED"}
CHEAP_HOST = re.compile(r"(?i)free|budget|disposable|shared tier")

CLAIM_MAP = {  # claim -> (indicator id, description, weight)
    "guaranteed_returns": ("W-GUARANTEED-RETURNS", "Page promises guaranteed returns/income", 0.6),
    "high_return_rate": ("W-HIGH-RETURN-RATE", "Page advertises a fixed high periodic return", 0.5),
    "double_money": ("W-DOUBLE-MONEY", "Page promises to double money", 0.5),
    "recruitment_income": ("W-RECRUITMENT-INCOME", "Income tied to recruiting/referring members", 0.5),
    "kyc_urgency": ("W-KYC-URGENCY", "Urgent KYC/account-block pressure wording", 0.5),
    "digital_arrest": ("W-DIGITAL-ARREST", "Arrest / legal-threat wording", 0.7),
    "task_earning": ("W-TASK-EARNING", "Task-for-pay earning wording", 0.5),
}


def build(*, host: str, access_state: str, analysis: dict, flags: list[dict], age_days: int | None, hosting: dict | None,
          tls: dict | None, blacklist_state: str, blacklist_src: str, complaint_count: int, payment_repeat: int,
          similar: list[dict], shared_with_flagged: list[str], evidence_ids: dict, has_complaint: bool) -> list[Ind]:
    inds: list[Ind] = []
    ev = lambda k: evidence_ids.get(k)  # noqa: E731
    brands = check_domain(host)
    bankgov = [b for b in brands if b["kind"] in ("bank", "gov", "finance")]
    # ---------------- domain (lexical: always evaluable)
    inds.append(Ind("D-LOOKALIKE", "domain", "Domain imitates a protected brand", 0.7, DIRECT, "url_lexical", "lookalike",
                    FIRED if brands else NOT_FIRED, 0.9, ev("html"),
                    (f"'{host}' contains/typosquats {brands[0]['brand']} but is not an official domain." if brands else "")))
    uni = unicode_lookalike(host)
    inds.append(Ind("D-UNICODE", "domain", "Punycode / mixed-script (homograph) hostname", 0.6, DIRECT, "url_lexical", "unicode",
                    FIRED if uni else NOT_FIRED, 0.9, ev("html"), uni["detail"] if uni else ""))
    words = [w for w in SUSPICIOUS_WORDS if w in host]
    inds.append(Ind("D-WORDS", "domain", "Sensitive words in domain (kyc/login/secure/...)", 0.3, WEAK, "url_lexical", "words",
                    FIRED if words else NOT_FIRED, 0.8, ev("html"), f"words: {', '.join(words)}" if words else ""))
    tld = host.rsplit(".", 1)[-1]
    inds.append(Ind("D-TLD", "domain", "High-abuse top-level domain", 0.3, WEAK, "url_lexical", "tld",
                    FIRED if tld in SUSPICIOUS_TLDS else NOT_FIRED, 0.7, ev("html"), f".{tld}"))
    if age_days is None:
        inds.append(Ind("D-NEW", "domain", "Recently registered domain", 0.5, WEAK, "dns_registration", "created", NOT_ASSESSED,
                        reason="Registration date unavailable (connector disabled or unreachable)"))
    else:
        inds.append(Ind("D-NEW", "domain", "Recently registered domain (< 90 days)", 0.5, WEAK, "dns_registration", "created",
                        FIRED if age_days < 90 else NOT_FIRED, 0.9, ev("enrichment"), f"Registered {age_days} days ago."))
    # ---------------- website
    ok = access_state in CONTENT_STATES
    forms = analysis.get("forms", []) if ok else []

    def web(id_, desc, w, tier, fam, key, cond, conf=0.9, reason="", evk="html"):
        if not ok:
            inds.append(Ind(id_, "website", desc, w, tier, fam, key, NOT_ASSESSED, reason=f"Page content not assessed (access state {access_state})."))
        else:
            inds.append(Ind(id_, "website", desc, w, tier, fam, key, FIRED if cond else NOT_FIRED, conf, ev(evk), reason if cond else ""))

    pw = [f for f in forms if f["has_password"]]
    web("W-CRED-LOOKALIKE", "Credential form on a lookalike of a bank/government/finance brand", 0.8, DIRECT, "page_content", "cred-form",
        bool(pw) and bool(bankgov), 0.9, f"Password field present on {host}, which imitates {bankgov[0]['brand']}." if bankgov else "")
    xo = [f for f in forms if (f["has_password"] or f["has_card_fields"]) and f["cross_origin_action"]]
    web("W-CRED-CROSS-ORIGIN", "Credential/card form posts to a different domain", 0.7, DIRECT, "page_content", "xorigin-form", bool(xo), 0.9,
        f"Form action {xo[0]['action']} differs from page host." if xo else "")
    for claim, (iid, desc, w) in CLAIM_MAP.items():
        hit = next((c for c in analysis.get("claims", []) if c["claim"] == claim), None) if ok else None
        web(iid, desc, w, DIRECT, "page_content", f"claim:{claim}", bool(hit), 0.9, f"Observed text: “{hit['text']}”" if hit else "")
    reg = next((c for c in analysis.get("claims", []) if c["claim"] == "regulator_claim"), None) if ok else None
    web("W-REGULATOR-CLAIM", "Unverified claim of regulator approval (SEBI/RBI)", 0.3, WEAK, "page_content", "claim:regulator", bool(reg), 0.8,
        f"Observed text: “{reg['text']}” — approval NOT verified" if reg else "")
    nocsrf = [f for f in forms if f["method"] == "post" and not f["has_csrf_token"]]
    web("W-NO-CSRF", "State-changing form without CSRF token", 0.2, WEAK, "page_content", "csrf", bool(nocsrf), 0.7)
    msg = analysis.get("static_code_observations", []) if ok else []
    web("W-STATIC-MESSAGING", "Script references a messaging/webhook API (STATIC reference; runtime use not shown)", 0.7, WEAK, "page_code",
        "messaging-api", bool(msg), 0.6, msg[0]["note"] if msg else "", evk="html")
    web("W-OBFUSCATION", "Script obfuscation markers", 0.3, CONTEXTUAL, "page_code", "obfuscation", bool(analysis.get("uses_obfuscation_markers")), 0.6)
    web("W-PAGE-INJECTION", "Page text attempts to instruct an AI/automated reader", 0.3, DIRECT, "page_content", "injection-text",
        bool(analysis.get("page_injection_text")), 0.8, str(analysis.get("page_injection_text", "")))
    # ---------------- payment (from the 16 flags; N/A flags are simply not part of the assessment)
    any_eval = False
    for f in flags:
        if f["state"] in ("TRIGGERED", "NOT_TRIGGERED"):
            any_eval = True
            inds.append(Ind(f"P-FLAG-{f['flag_no']:02d}", "payment", f["name"], f["weight"], DIRECT, "payment_artefact", f"flag:{f['flag_no']}",
                            FIRED if f["state"] == "TRIGGERED" else NOT_FIRED, f["confidence"], ev("html"), f["reason"]))
        elif f["state"] == "NOT_ASSESSED":
            inds.append(Ind(f"P-FLAG-{f['flag_no']:02d}", "payment", f["name"], f["weight"], DIRECT, "payment_artefact", f"flag:{f['flag_no']}",
                            NOT_ASSESSED, reason=f["reason"]))
    # ---------------- infrastructure
    prov = (hosting or {}).get("provider")
    if not prov:
        inds.append(Ind("I-CHEAP-HOSTING", "infrastructure", "Free / disposable hosting", 0.4, WEAK, "hosting_network", "hosting", NOT_ASSESSED,
                        reason="Hosting provider unknown"))
    else:
        inds.append(Ind("I-CHEAP-HOSTING", "infrastructure", "Free / disposable hosting", 0.4, WEAK, "hosting_network", "hosting",
                        FIRED if CHEAP_HOST.search(prov) else NOT_FIRED, 0.7, ev("enrichment"), f"Provider: {prov}"))
    if not tls:
        inds.append(Ind("I-TLS-WEAK", "infrastructure", "Self-signed / broken certificate chain", 0.3, WEAK, "tls_certificate", "tls", NOT_ASSESSED,
                        reason="TLS data unavailable"))
    else:
        bad = tls.get("self_signed")
        inds.append(Ind("I-TLS-WEAK", "infrastructure", "Self-signed / broken certificate chain", 0.3, WEAK, "tls_certificate", "tls",
                        FIRED if bad else NOT_FIRED, 0.8, ev("enrichment"), "Certificate is self-signed." if bad else ""))
    if hosting is None and not shared_with_flagged:
        inds.append(Ind("I-SHARED-FLAGGED", "infrastructure", "Shares IP/nameserver with a flagged domain", 0.5, WEAK, "hosting_network",
                        "shared-infra", NOT_ASSESSED, reason="Infrastructure data unavailable"))
    else:
        inds.append(Ind("I-SHARED-FLAGGED", "infrastructure", "Shares IP/nameserver with a flagged domain (technical link only)", 0.5, WEAK,
                        "hosting_network", "shared-infra", FIRED if shared_with_flagged else NOT_FIRED, 0.6, ev("enrichment"),
                        ("Shared with: " + ", ".join(shared_with_flagged) + ". Not proof of common ownership.") if shared_with_flagged else ""))
    # ---------------- intelligence
    bl = {"Confirmed Blacklisted": (0.9, DIRECT), "Reported": (0.6, DIRECT), "Suspected": (0.4, WEAK)}
    if blacklist_state in bl:
        w, t = bl[blacklist_state]
        inds.append(Ind("N-BLACKLIST", "intelligence", f"Blacklist status: {blacklist_state}", w, t, "local_intelligence", "blacklist",
                        FIRED, 0.9, None, f"Source: {blacklist_src}. An intelligence indicator, not a fraud verdict."))
    elif blacklist_state == "Not Found":
        inds.append(Ind("N-BLACKLIST", "intelligence", "Blacklist status: Not Found", 0.9, DIRECT, "local_intelligence", "blacklist", NOT_FIRED,
                        1.0, None, ""))
    else:
        inds.append(Ind("N-BLACKLIST", "intelligence", "Blacklist status: Unknown", 0.9, DIRECT, "local_intelligence", "blacklist", NOT_ASSESSED,
                        reason="No blacklist source could be searched"))
    inds.append(Ind("N-REPEAT-COMPLAINTS", "intelligence", "Domain named in multiple complaints", 0.4, DIRECT, "complaint_context",
                    f"complaints:{complaint_count}", FIRED if complaint_count >= 2 else NOT_FIRED, 0.9, None,
                    f"Named in {complaint_count} complaints." if complaint_count >= 2 else ""))
    inds.append(Ind("N-PAYMENT-REPEAT", "intelligence", "Payment identifier seen in other complaints/captures", 0.6, DIRECT, "local_intelligence",
                    "payment-repeat", FIRED if payment_repeat >= 2 else NOT_FIRED, 0.9, None,
                    f"Identifier appears in {payment_repeat} complaints/captures." if payment_repeat >= 2 else ""))
    for s in similar[:3]:
        inds.append(Ind(f"N-SIMILAR-{s['other_domain']}", "intelligence", f"Technical similarity to {s['other_domain']} (flagged)", 0.4, WEAK,
                        "visual_similarity", f"sim:{s['other_domain']}", FIRED, 0.7, None,
                        f"Text {s['text']:.2f}, DOM {s['dom']:.2f}. Technical similarity only; not proof of common ownership."))
    if has_complaint:
        inds.append(Ind("N-COMPLAINT-CONTEXT", "intelligence", "Complaint narrative reports loss/deception", 0.3, CONTEXTUAL, "complaint_context",
                        "complaint-ctx", FIRED, 0.8, None, "Context only; cannot raise the score by itself."))
    return inds
