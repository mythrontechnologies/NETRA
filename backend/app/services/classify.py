"""Website / fraud type recommendation (rule-based, human-confirmed).
A label with one signal kind is a WEAK_SIGNAL; two or more kinds are PROPOSED; only an officer CONFIRMS.
classification_confidence is None in Stage 1 (no calibrated classifier) — never invented."""
from __future__ import annotations

import re

from .brands import check_domain



def classify(host: str, analysis: dict, payment_modes: set[str], complaint_cats: list[str], llm_cats: list[str],
             complaint_text: str = "") -> list[dict]:
    text = (analysis.get("visible_text", "") + " " + analysis.get("title", "")).lower()
    claims = {c["claim"] for c in analysis.get("claims", [])}
    forms = analysis.get("forms", [])
    cred = any(f["has_password"] for f in forms)
    card = any(f["has_card_fields"] for f in forms)
    brands = check_domain(host)
    cat_text = " ".join(complaint_cats + llm_cats + [complaint_text]).lower()
    out: dict[tuple[str, str], dict] = {}

    def sig(kind: str, label: str, fam: str, signal_kind: str, why: str, ftype="fraud_type"):
        e = out.setdefault((ftype, label), {"kind": ftype, "label": label, "family": fam, "signal_kinds": [], "signals": []})
        if signal_kind not in e["signal_kinds"]:
            e["signal_kinds"].append(signal_kind)
        e["signals"].append({"kind": signal_kind, "why": why})

    bank_brand = [b for b in brands if b["kind"] == "bank"]
    gov_brand = [b for b in brands if b["kind"] == "gov"]
    if bank_brand:
        sig("page_content_rules" if cred else "similarity_to_brand", "Fake bank", "IMP", "similarity_to_brand", f"Domain imitates {bank_brand[0]['brand']} ({bank_brand[0]['match']})")
        if cred:
            sig("page_content_rules", "Fake bank", "IMP", "page_content_rules", "Credential form on a domain the brand does not own")
            sig("page_content_rules", "Fake login page", "IMP", "page_content_rules", "Password field on lookalike domain")
            sig("similarity_to_brand", "Fake login page", "IMP", "similarity_to_brand", "Brand lookalike domain")
            sig("page_content_rules", "Phishing", "IMP", "page_content_rules", "Credential collection on lookalike domain")
            sig("similarity_to_brand", "Phishing", "IMP", "similarity_to_brand", "Brand lookalike domain")
        if "kyc_urgency" in claims:
            sig("page_content_rules", "Phishing", "IMP", "page_content_rules", "KYC urgency wording")
    if gov_brand:
        sig("similarity_to_brand", "Fake government portal", "IMP", "similarity_to_brand", f"Domain imitates {gov_brand[0]['brand']}")
        if cred or card or payment_modes:
            sig("page_content_rules", "Fake government portal", "IMP", "page_content_rules", "Collects credentials/payment")
    if claims & {"guaranteed_returns", "high_return_rate", "double_money"}:
        sig("page_content_rules", "Fake investment or trading site", "INV", "page_content_rules", "Return claims: " + ", ".join(sorted(claims & {"guaranteed_returns", "high_return_rate", "double_money"})))
        sig("page_content_rules", "Guaranteed returns", "INV", "page_content_rules", "Guaranteed/high return claim")
        if re.search(r"invest|trading|wealth|deposit|portfolio", cat_text):
            sig("complaint_context", "Fake investment or trading site", "INV", "complaint_context", "Complaint describes investment loss")
            sig("complaint_context", "Guaranteed returns", "INV", "complaint_context", "Complaint describes investment loss")
    if "recruitment_income" in claims:
        sig("page_content_rules", "Fraudulent MLM", "INV", "page_content_rules", "Income tied to recruitment/referral")
        sig("page_content_rules", "Recruitment-driven income", "INV", "page_content_rules", "Income tied to recruitment/referral")
        if re.search(r"mlm|network marketing|chain|referral|join|recruit|member|tamil|மல்டி|உறுப்பினர்", cat_text):
            sig("complaint_context", "Fraudulent MLM", "INV", "complaint_context", "Complaint mentions referral/recruitment scheme")
    if "task_earning" in claims:
        sig("page_content_rules", "Task-based earning", "INV", "page_content_rules", "Task-for-pay wording")
        if re.search(r"task|like|subscribe|part.?time", cat_text):
            sig("complaint_context", "Task-based earning", "INV", "complaint_context", "Complaint mentions task earning")
    if "digital_arrest" in claims:
        sig("page_content_rules", "Digital arrest impersonation", "OTH", "page_content_rules", "Arrest/legal-threat wording")
    if re.search(r"loan", text) and (card or payment_modes or cred):
        sig("page_content_rules", "Fake loan portal", "IMP", "page_content_rules", "Loan offer with payment/credential collection")
        if re.search(r"loan", cat_text):
            sig("complaint_context", "Fake loan portal", "IMP", "complaint_context", "Complaint mentions loan")
    for c in llm_cats:  # local-model suggestion is a weak complaint-context signal only
        lab = c.capitalize()
        if c != "other":
            sig("complaint_context", lab[0].upper() + lab[1:], "", "complaint_context", "Suggested by local model from complaint narrative (proposal only)")
    res = []
    for e in out.values():
        e["status"] = "PROPOSED" if len(e["signal_kinds"]) >= 2 else "WEAK_SIGNAL"
        e["classification_confidence"] = None
        res.append(e)
    # website type
    wt = None
    if cred and bank_brand:
        wt = ("Banking login (lookalike)", ["page_content_rules", "similarity_to_brand"])
    elif claims & {"guaranteed_returns", "high_return_rate"}:
        wt = ("Investment / trading", ["page_content_rules"])
    elif "recruitment_income" in claims:
        wt = ("Network-marketing / earning scheme", ["page_content_rules"])
    elif card or payment_modes:
        wt = ("Payment / e-commerce", ["page_content_rules"])
    elif cred:
        wt = ("Login page", ["page_content_rules"])
    if wt:
        res.append({"kind": "website_type", "label": wt[0], "family": "", "signal_kinds": wt[1], "signals": [],
                    "status": "PROPOSED" if len(wt[1]) >= 2 else "WEAK_SIGNAL", "classification_confidence": None})
    return sorted(res, key=lambda r: (r["kind"], r["label"]))
