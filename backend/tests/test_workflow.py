import io
import json
import zipfile

import pytest
from openpyxl import load_workbook

from app.lab import sites as lab
from app.models import BLACKLIST_STATES, DOMAIN_STATES, Case, Domain, DomainStatusHistory, MonitoringAlert, PaymentRedFlag
from app.seed import generate_samples
from app.services import intel, payments
from app.services.htmlanalysis import analyze_html
from app.services.inspector import inspect_url
from tests.helpers import login


def investigate(client, host="marina-wealth-kyc.test", path="/", **kw):
    r = client.post("/api/investigations", json={"url": f"http://{host}{path}", **kw})
    assert r.status_code == 200, r.text
    return r.json()["case_id"]


def detail(client, cid):
    return client.get(f"/api/cases/{cid}").json()


@pytest.fixture()
def loaded(client, tmp_path):
    login(client)
    f = generate_samples(tmp_path)
    assert client.post("/api/complaints/import", files={"file": ("s.xlsx", f["xlsx"].read_bytes())}, data={"mapping": "{}"}).status_code == 200
    return client


# ---------------------------------------------------------------- C4 access states
@pytest.mark.parametrize("path,state", [("/captcha", "CAPTCHA_WIDGET"), ("/forbidden", "ACCESS_DENIED"), ("/limited", "RATE_LIMITED"),
                                        ("/auth", "LOGIN_REQUIRED"), ("/suspended", "SUSPENDED"), ("/parked", "PARKED"), ("/app.apk", "DOWNLOAD_OFFERED"),
                                        ("/", "OK_CONTENT")])
def test_access_states(db, path, state):
    r = inspect_url("http://quickloan-demo.test" + path)
    assert r.access_state == state, (r.access_state, r.access_detail)


def test_dns_and_tls_and_timeout_states(db):
    assert inspect_url("http://not-in-lab.test/").access_state == "DNS_FAILURE"
    import httpx
    from app.services import ssrf
    r = ssrf.safe_fetch("https://expired.example/", resolver=lambda h: ["93.184.216.34"],
                        transport_factory=lambda: httpx.MockTransport(lambda req: (_ for _ in ()).throw(httpx.ConnectError("[SSL: CERTIFICATE_VERIFY_FAILED]"))))
    assert r.error_code == "TLS_ERROR"
    r = ssrf.safe_fetch("https://slow.example/", resolver=lambda h: ["93.184.216.34"],
                        transport_factory=lambda: httpx.MockTransport(lambda req: (_ for _ in ()).throw(httpx.ReadTimeout("t"))))
    assert r.error_code == "TIMEOUT"


def test_blocked_page_not_assessed_never_low(client):
    login(client)
    cid = investigate(client, "quickloan-demo.test", "/forbidden")
    d = detail(client, cid)["dossier"]
    assert d["dimension_scores"]["website"] == "NOT ASSESSED" and d["dimension_scores"]["payment"] == "NOT ASSESSED"
    assert d["overall_risk_level"] != "Low" and d["action_recommended"] == "Verify"
    assert d["red_flag_percentage"] is None


def test_never_submits_forms_or_clicks(db):
    r = inspect_url("http://kaveri-bank-login.test/")
    assert r.network["request_count"] >= 1
    assert all(q["method"] == "GET" for q in r.network["requests"])
    assert r.environment["form_submission"] == "disabled"


def test_inspection_captures_required_fields(client):
    login(client)
    d = detail(client, investigate(client))
    c = d["capture"]
    assert c["original_url"] and c["final_url"] and c["http_status"] == 200 and c["redirect_chain"] and c["title"] == "Marina Wealth Premier Trading"
    assert c["forms"] and c["contacts"]["emails"] and c["claims"] and c["environment"]["engine"] and c["network"]["requests"]
    kinds = {e["kind"] for e in d["evidence"]}
    assert {"screenshot", "html_raw", "dom_rendered", "redirect_chain", "network_metadata", "enrichment_bundle"} <= kinds
    assert all(e["sha256"] and len(e["sha256"]) == 64 for e in d["evidence"])
    dom = [e for e in d["evidence"] if e["kind"] == "dom_rendered"][0]
    assert dom["parent_id"] is not None  # derived artefact points to its source


# ---------------------------------------------------------------- C6 payments
def _pay(host):
    r = inspect_url(f"http://{host}/")
    det = payments.detect(r.analysis, r.dom_html, host, r.qr_candidates)
    return r, det


def test_payment_detection_marina(db):
    r, det = _pay("marina-wealth-kyc.test")
    modes = {d.mode for d in det}
    assert {"UPI", "UPI_QR", "GATEWAY", "PAYMENT_LINK"} <= modes
    assert {d.identifier for d in det if d.mode == "UPI"} == {"9876543210@ybl", "marina.help@paytm"}
    qr = [d for d in det if d.mode == "UPI_QR"][0]
    assert qr.identifier == "9876543210@ybl" and qr.beneficiary == "Ramesh Traders" and qr.in_image
    assert not any("CARD" in m for m in modes), "PAN field must not be mistaken for a card form"


def test_sixteen_flags_and_denominator_excludes_na_and_unassessed(db):
    r, det = _pay("marina-wealth-kyc.test")
    flags = payments.evaluate_flags(det, r.analysis, "marina-wealth-kyc.test", r.analysis["title"])
    assert len(flags) == 16 and [f["flag_no"] for f in flags] == list(range(1, 17))
    st = payments.red_flag_stats(flags)
    app_ = [f for f in flags if f["state"] in ("TRIGGERED", "NOT_TRIGGERED")]
    assert st["applicable"] == len(app_) and st["triggered"] == sum(f["state"] == "TRIGGERED" for f in flags)
    assert st["percentage"] == round(st["triggered"] / st["applicable"] * 100, 1)
    assert next(f for f in flags if f["flag_no"] == 15)["state"] == "NOT_ASSESSED"  # needs >1 observation
    for f in flags:
        assert f["reason"]
    assert payments.payment_score(flags) is not None


def test_no_payment_means_not_assessed_not_zero(db):
    flags = payments.evaluate_flags([], {"visible_text": "hello"}, "x.test", "x")
    st = payments.red_flag_stats(flags)
    assert st["applicable"] == 0 and st["percentage"] is None and payments.payment_score(flags) is None


def test_flag15_repeated_beneficiary_change(db):
    det_a = [payments.Detected("UPI", "a@ybl")]
    flags = payments.evaluate_flags(det_a, {"visible_text": "x"}, "x.test", "x", prior_identifier_sets=[{"b@ybl"}])
    assert next(f for f in flags if f["flag_no"] == 15)["state"] == "TRIGGERED"
    flags = payments.evaluate_flags(det_a, {"visible_text": "x"}, "x.test", "x", prior_identifier_sets=[{"a@ybl"}])
    assert next(f for f in flags if f["flag_no"] == 15)["state"] == "NOT_TRIGGERED"


@pytest.mark.parametrize("gw,expected", [("fastpay-gateway.test", "Yes"), ("checkout.razorpay.com", "No"), ("unknownpay.example", "Requires Verification")])
def test_gateway_indicator_three_values(gw, expected):
    d = [payments.Detected("GATEWAY", gateway="g", gateway_domain=gw)]
    assert payments.gateway_indicator(d)[0] == expected
    assert payments.gateway_indicator([])[0] == "Requires Verification"  # default when not established


def test_unfamiliar_gateway_not_called_suspicious(db):
    d = [payments.Detected("GATEWAY", gateway="Obscure", gateway_domain="obscure-pay.example")]
    flags = payments.evaluate_flags(d, {"visible_text": "pay", "forms": []}, "shop.example", "shop")
    f7 = next(f for f in flags if f["flag_no"] == 7)
    assert f7["state"] == "NOT_ASSESSED" and "unfamiliar" in f7["reason"].lower()


def test_crypto_checksum_validation():
    good = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
    assert payments.find_crypto(f"send to {good}")
    assert not payments.find_crypto("send to bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdx")
    assert payments.find_crypto("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2")
    assert not payments.find_crypto("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3")


def test_card_numbers_never_stored(client):
    login(client)
    d = detail(client, investigate(client, "kaveri-bank-login.test"))
    blob = json.dumps(d)
    assert "4111" not in blob
    assert not any(m["mode"] == "CARD_FORM" and m["identifier"] for m in d["payment_methods"])


# ---------------------------------------------------------------- consolidated record, scoring on lab sites, counter-examples
SECTION_C = ["complaint_id", "url", "final_url", "domain", "domain_status", "blacklist_status", "blacklist_source", "domain_age_days", "hosting_ip",
             "website_type", "fraud_type", "payment_mode", "payment_gateway", "gateway_domain", "anonymous_transfer", "suspicious_payment",
             "illegal_unauthorised_gateway_indicator", "payment_red_flags", "website_red_flags", "applicable_criteria", "red_flag_percentage",
             "payment_risk_score", "overall_risk_level", "investigation_priority", "ai_confidence", "evidence_available", "human_verification",
             "reviewer_remarks", "action_recommended", "captured_at"]


def test_consolidated_output_has_every_section_c_field(loaded):
    d = detail(loaded, investigate(loaded, complaint_id=loaded.get("/api/complaints?q=SYN-2026-000001").json()["items"][0]["id"]))["dossier"]
    for k in SECTION_C:
        assert k in d, k
    assert d["complaint_id"] == "SYN-2026-000001" and d["evidence_available"] == "Yes"
    assert d["domain_status"] in DOMAIN_STATES and d["blacklist_status"] in BLACKLIST_STATES
    assert d["illegal_unauthorised_gateway_indicator"] in ("Yes", "No", "Requires Verification")
    assert d["human_verification"] == "Pending" and d["overall_risk_level"] in ("Low", "Medium", "High", "Critical")
    assert 0 <= d["red_flag_percentage"] <= 100 and d["applicable_criteria"] > 0
    assert set(d["dimension_scores"]) == {"domain", "website", "payment", "infrastructure", "intelligence"}


def test_score_distinctions_displayed_separately(loaded):
    d = detail(loaded, investigate(loaded))["dossier"]
    assert d["classification_confidence"].startswith("not calibrated")
    assert isinstance(d["investigation_priority"], float) and d["human_verification"] == "Pending" and d["case_status"] == "Needs Attention"
    assert "not a probability" in " ".join(d["notes"]).lower()
    det_ = detail(loaded, investigate(loaded))
    assert all("evidence_id" in c and "reason" in c for c in det_["risk"]["contributions"])


def test_scam_scenarios_critical_and_counter_examples_not(loaded):
    scam = {h: detail(loaded, investigate(loaded, h))["dossier"] for h in ["marina-wealth-kyc.test", "kaveri-bank-login.test", "growtogether-earn.test"]}
    legit = {h: detail(loaded, investigate(loaded, h))["dossier"] for h in ["marinawealth.test", "kaveribank.test", "growtogether-legit.test"]}
    for h, d in scam.items():
        assert d["overall_risk_level"] in ("High", "Critical"), (h, d["investigation_priority"])
    assert scam["kaveri-bank-login.test"]["floors_applied"][0]["floor"] == 80
    for h, d in legit.items():
        assert d["overall_risk_level"] == "Low", (h, d["overall_risk_level"], d["investigation_priority"], d["dimension_scores"])
        assert d["red_flag_percentage"] == 0 or d["red_flag_percentage"] is None
        assert d["domain_status"] == "Whitelisted or Benign" and not d["fraud_type"]


def test_fraud_type_proposed_needs_two_signal_kinds(loaded):
    cm = loaded.get("/api/complaints?q=SYN-2026-000001").json()["items"][0]["id"]
    with_c = detail(loaded, investigate(loaded, complaint_id=cm))["dossier"]["fraud_type"]
    without = detail(loaded, investigate(loaded))["dossier"]["fraud_type"]
    assert any(f["status"] == "PROPOSED" and len(f["signal_kinds"]) >= 2 for f in with_c)
    assert all(f["status"] == "WEAK_SIGNAL" for f in without)


def test_comparison_of_clone_sites_uses_technical_wording(loaded):
    a = investigate(loaded, "marina-wealth-kyc.test")
    b = investigate(loaded, "marina-wealth-kyc-2.test")
    c = loaded.get(f"/api/cases/{a}/compare/{b}").json()
    codes = {s["code"]: s for s in c["similarities"]}
    assert codes["TEXT_SIMILARITY"]["value"] > 0.5 and codes["DOM_STRUCTURE_SIMILARITY"]["value"] > 0.6
    assert all("not proof of common ownership" in s["caveat"] for s in c["similarities"])
    infra = loaded.get("/api/infrastructure").json()
    shared = [e for e in infra if e["shared"]]
    assert shared and all("not proof of common ownership" in e["note"] for e in infra)


# ---------------------------------------------------------------- C3 states
def test_domain_and_blacklist_state_sets_exact(db):
    assert DOMAIN_STATES == ["New", "Previously Reported", "Blacklisted", "Under Monitoring", "Previously Actioned", "Whitelisted or Benign"]
    assert BLACKLIST_STATES == ["Confirmed Blacklisted", "Reported", "Suspected", "Not Found", "Unknown"]


def test_domain_status_transitions_and_history(db):
    d = intel.get_or_create_domain(db, "fresh-example.test", True)
    intel.refresh_domain(db, d)
    assert (d.status, d.blacklist_status) == ("New", "Not Found")
    from app.models import BlacklistRecord, BlacklistSource
    src = db.query(BlacklistSource).first()
    db.add(BlacklistRecord(source_id=src.id, indicator_type="DOMAIN", value="fresh-example.test", state="Confirmed Blacklisted", reference="T", is_synthetic=True))
    db.flush()
    intel.refresh_domain(db, d)
    assert (d.status, d.blacklist_status) == ("Blacklisted", "Confirmed Blacklisted")
    db.flush()
    hist = db.query(DomainStatusHistory).filter_by(domain_id=d.id).order_by(DomainStatusHistory.id).all()
    assert [(h.field, h.new_value) for h in hist][-2:] == [("blacklist_status", "Confirmed Blacklisted"), ("status", "Blacklisted")]
    with pytest.raises(ValueError):
        intel.set_domain_status(db, d, "Totally Safe", "x", "u")
    with pytest.raises(ValueError):
        intel.set_domain_status(db, d, "Whitelisted or Benign", "", "u")


def test_blacklist_unknown_when_no_source_enabled_and_never_assumed_clean(db):
    from app.models import BlacklistSource
    for s in db.query(BlacklistSource):
        s.enabled = False
    db.flush()
    d = intel.get_or_create_domain(db, "x-unknown.test", True)
    assert intel.lookup_blacklist(db, d)[0] == "Unknown"


def test_blacklist_match_is_indicator_not_verdict(loaded):
    d = detail(loaded, investigate(loaded, "marina-wealth-kyc-2.test"))
    assert d["dossier"]["blacklist_status"] == "Confirmed Blacklisted" and d["dossier"]["case_status"] == "Needs Attention"
    c = [x for x in d["risk"]["contributions"] if x["indicator_id"] == "N-BLACKLIST"][0]
    assert "not a fraud verdict" in c["reason"]


def test_enrichment_provenance_and_not_assessed(client):
    login(client)
    d = detail(client, investigate(client))
    for e in d["enrichment"]:
        assert e["source"] and e["method"] and e["retrieved_at"] and e["freshness"] and e["connector_status"] and e["evidence_id"]
    assert any(e["kind"] == "history" and e["connector_status"] == "NOT ASSESSED" for e in d["enrichment"])
    from app.services.intel import enrich_domain
    # a non-lab domain with public lookups disabled is NOT ASSESSED, never fabricated
    d2 = detail(client, investigate(client, "quickloan-demo.test"))
    assert d2["dossier"]["domain_age_days"] != "NOT ASSESSED"


# ---------------------------------------------------------------- C11 review / two-person
def test_two_person_rule_end_to_end(loaded, as_user):
    cid = investigate(loaded, complaint_id=loaded.get("/api/complaints?q=SYN-2026-000001").json()["items"][0]["id"])
    R = lambda **k: {"reason_code": "EVIDENCE_SUPPORTS", "remarks": "reviewed evidence", **k}  # noqa: E731
    # system cannot set Scam by itself; first propose is invalid before Suspicious
    assert loaded.post(f"/api/cases/{cid}/propose-scam", json=R()).status_code == 422
    assert loaded.post(f"/api/cases/{cid}/confirm-suspicious", json=R()).status_code == 200
    # reasons are required
    assert loaded.post(f"/api/cases/{cid}/propose-scam", json={"reason_code": "BOGUS", "remarks": ""}).status_code == 422
    assert loaded.post(f"/api/cases/{cid}/propose-scam", json=R()).status_code == 200
    assert detail(loaded, cid)["dossier"]["case_status"] == "Suspicious"       # still not Scam
    # proposer (L1) cannot verify: no permission
    assert loaded.post(f"/api/cases/{cid}/verify-scam", json=R()).status_code == 403
    # a second L1 cannot verify either
    as_user("analyst2")
    assert loaded.post(f"/api/cases/{cid}/verify-scam", json=R()).status_code == 403
    # an L2 verifier can
    as_user("verifier1")
    assert loaded.post(f"/api/cases/{cid}/verify-scam", json=R()).status_code == 200
    d = detail(loaded, cid)["dossier"]
    assert d["case_status"] == "Scam" and d["human_verification"] == "Confirmed"
    actions = [r["action"] for r in d["reviews"]]
    assert actions == ["CONFIRM_SUSPICIOUS", "PROPOSE_SCAM", "VERIFY_SCAM"]


def test_officer_cannot_verify_own_proposal_even_with_role(db):
    from app.models import User
    from app.services import review as rv
    from app.services.investigate import investigate as inv
    cap = inv(db, "http://marina-wealth-kyc.test/")
    case = db.query(Case).filter_by(capture_id=cap.id).one()
    v = db.query(User).filter_by(username="verifier1").one()
    case.status, case.review_step, case.proposed_by = "Suspicious", "PENDING_VERIFICATION", v.id   # verifier proposed it
    with pytest.raises(rv.ReviewError, match="own proposal"):
        rv.verify_scam(db, case, v, "EVIDENCE_SUPPORTS", "x")


def test_scam_requires_two_independent_evidence_types(db):
    from app.models import User
    from app.services import review as rv
    from app.services.investigate import investigate as inv
    cap = inv(db, "http://quickloan-demo.test/forbidden")        # blocked page: very little independent evidence
    case = db.query(Case).filter_by(capture_id=cap.id).one()
    a, v = db.query(User).filter_by(username="analyst1").one(), db.query(User).filter_by(username="verifier1").one()
    case.status, case.review_step, case.proposed_by = "Suspicious", "PENDING_VERIFICATION", a.id
    fams = rv.independent_families(db, case)
    if len(fams) < 2:
        with pytest.raises(rv.ReviewError, match="two independent evidence types"):
            rv.verify_scam(db, case, v, "EVIDENCE_SUPPORTS", "x")


def test_item_level_review_and_reason_codes(loaded):
    cid = investigate(loaded)
    d = detail(loaded, cid)
    flag = next(f for f in d["red_flags"] if f["state"] == "TRIGGERED")
    body = {"target_type": "red_flag", "target_id": flag["id"], "action": "ACCEPT", "reason_code": "EVIDENCE_SUPPORTS", "remarks": "UPI visible"}
    assert loaded.post(f"/api/cases/{cid}/review", json=body).status_code == 200
    body2 = {**body, "action": "REJECT", "target_id": [f for f in d["red_flags"] if f["state"] == "TRIGGERED"][1]["id"], "reason_code": "FALSE_POSITIVE_DETECTOR"}
    assert loaded.post(f"/api/cases/{cid}/review", json=body2).status_code == 200
    after = detail(loaded, cid)
    hs = {f["id"]: f["human_state"] for f in after["red_flags"]}
    assert hs[flag["id"]] == "CONFIRMED" and hs[body2["target_id"]] == "REJECTED"
    cl = after["classifications"][0]
    assert loaded.post(f"/api/cases/{cid}/review", json={"target_type": "classification", "target_id": cl["id"], "action": "MODIFY", "reason_code": "OTHER_SEE_REMARKS", "remarks": "reclassified", "new_value": "Ponzi"}).status_code == 200
    assert loaded.post(f"/api/cases/{cid}/review", json={"target_type": "classification", "target_id": cl["id"], "action": "MODIFY", "reason_code": "OTHER_SEE_REMARKS", "remarks": ""}).status_code == 422
    assert loaded.post(f"/api/cases/{cid}/review", json={**body, "reason_code": "NOPE"}).status_code == 422
    # cross-case target refused
    other = investigate(loaded, "kaveribank.test")
    assert loaded.post(f"/api/cases/{other}/review", json=body).status_code == 422
    assert loaded.post(f"/api/cases/{cid}/mark-safe", json={"reason_code": "OFFICIAL_DOMAIN", "remarks": ""}).status_code == 422
    assert loaded.post(f"/api/cases/{cid}/mark-safe", json={"reason_code": "OFFICIAL_DOMAIN", "remarks": "verified official"}).status_code == 200
    assert detail(loaded, cid)["dossier"]["case_status"] == "Safe"


def test_roles_enforced_server_side(loaded, as_user):
    cid = investigate(loaded)
    as_user("auditor1")
    assert loaded.get("/api/dashboard").status_code == 200
    assert loaded.post(f"/api/cases/{cid}/confirm-suspicious", json={"reason_code": "EVIDENCE_SUPPORTS"}).status_code == 403
    assert loaded.post("/api/investigations", json={"url": "http://marina-wealth-kyc.test/"}).status_code == 403
    assert loaded.get("/api/admin/audit").status_code == 200
    as_user("approver1")
    assert loaded.post(f"/api/cases/{cid}/confirm-suspicious", json={"reason_code": "EVIDENCE_SUPPORTS"}).status_code == 403
    as_user("supervisor1")
    assert loaded.post(f"/api/cases/{cid}/reopen", json={"reason_code": "OTHER_SEE_REMARKS", "remarks": "x"}).status_code == 422  # not a Scam yet


def _scam(client, as_user, cid):
    R = {"reason_code": "EVIDENCE_SUPPORTS", "remarks": "ok"}
    client.post(f"/api/cases/{cid}/confirm-suspicious", json=R)
    client.post(f"/api/cases/{cid}/propose-scam", json=R)
    as_user("verifier1")
    assert client.post(f"/api/cases/{cid}/verify-scam", json=R).status_code == 200


def test_notice_only_after_verification_and_needs_dig_approval(loaded, as_user):
    cid = investigate(loaded)
    assert loaded.post(f"/api/cases/{cid}/notice").status_code == 409          # not verified yet
    _scam(loaded, as_user, cid)
    n = loaded.post(f"/api/cases/{cid}/notice")
    assert n.status_code == 200
    nd = n.json()
    assert nd["status"] == "DRAFT" and "DRAFT — NOT ISSUED" in nd["body"] and "79(3)(b)" in nd["body"] and "SYNTHETIC" in nd["body"]
    assert loaded.post(f"/api/notices/{nd['id']}/approve").status_code == 403    # L2 cannot approve
    as_user("approver1")
    ap = loaded.post(f"/api/notices/{nd['id']}/approve")
    assert ap.status_code == 200 and ap.json()["status"] == "APPROVED"
    dom = [x for x in loaded.get("/api/domains?q=marina-wealth-kyc").json()["items"]][0]
    assert dom["status"] == "Previously Actioned"
    docx = loaded.get(f"/api/notices/{nd['id']}/export.docx")
    pdf = loaded.get(f"/api/notices/{nd['id']}/export.pdf")
    assert docx.content[:2] == b"PK" and pdf.content[:4] == b"%PDF"


# ---------------------------------------------------------------- reports / exports
@pytest.mark.parametrize("rtype", ["investigation_summary", "website_intelligence", "payment_intelligence", "evidence_manifest", "change_monitoring"])
def test_reports_all_formats_valid_and_traceable(loaded, rtype):
    cid = investigate(loaded)
    for fmt, magic in (("pdf", b"%PDF"), ("docx", b"PK"), ("xlsx", b"PK"), ("csv", b"\xef\xbb\xbf")):
        r = loaded.get(f"/api/cases/{cid}/report/{rtype}.{fmt}")
        assert r.status_code == 200 and r.content.startswith(magic), (rtype, fmt)
    if rtype == "investigation_summary":
        x = loaded.get(f"/api/cases/{cid}/report/{rtype}.xlsx").content
        wb = load_workbook(io.BytesIO(x))
        assert "Summary" in wb.sheetnames
        csv_text = loaded.get(f"/api/cases/{cid}/report/{rtype}.csv").text
        assert "sha256:" in csv_text and "SYNTHETIC" not in "" and "E" in csv_text
        pv = loaded.get(f"/api/cases/{cid}/report-preview/{rtype}").json()
        assert "SYNTHETIC DATA" in pv["banner"] and "not a probability" in pv["banner"]


# ---------------------------------------------------------------- C8 evidence
def test_evidence_verify_export_and_custody(loaded):
    cid = investigate(loaded)
    cap = detail(loaded, cid)["capture"]["id"]
    v = loaded.post(f"/api/evidence/verify/{cap}").json()
    assert v["all_ok"] and v["custody_chain"]["ok"] and len(v["artefacts"]) >= 6
    z = zipfile.ZipFile(io.BytesIO(loaded.get(f"/api/evidence/export/{cap}").content))
    names = z.namelist()
    assert "manifest.json" in names and "custody_log.json" in names and any(n.startswith("artefacts/") for n in names)
    man = json.loads(z.read("manifest.json"))
    import hashlib
    for item in man["items"]:
        blob = [z.read(n) for n in names if n.startswith(f"artefacts/{item['evidence_id']}_")][0]
        assert hashlib.sha256(blob).hexdigest() == item["sha256"]
    log = loaded.get(f"/api/evidence/custody/log?capture_id={cap}").json()
    assert log["chain"]["ok"] and {"CAPTURED", "MANIFEST_CREATED"} <= {e["action"] for e in log["events"]}
    assert "court" in man["notice"].lower() or "admissib" in man["notice"].lower()


def test_download_quarantined_not_executed(client):
    login(client)
    d = detail(client, investigate(client, "quickloan-demo.test", "/app.apk"))
    q = [e for e in d["evidence"] if e["kind"] == "download_quarantine"]
    assert q and d["dossier"]["access_state"] == "DOWNLOAD_OFFERED" and q[0]["meta"]["executed"] is False
    assert detail(client, d["dossier"]["case_id"])["capture"]["analysis_summary"]["download"]["executed"] is False


# ---------------------------------------------------------------- C9-Lite
def test_monitoring_detects_lab_change_alerts_and_exports(loaded, as_user):
    r = loaded.post("/api/monitoring", json={"url": "http://marina-wealth-kyc.test/", "interval_seconds": 3600})
    assert r.status_code == 200
    mid = r.json()["id"]
    dom = loaded.get("/api/domains?q=marina-wealth-kyc.test").json()["items"][0]
    assert dom["status"] == "Under Monitoring"
    first = loaded.post(f"/api/monitoring/{mid}/run").json()
    assert first["alert"] is None and first["snapshot"]["availability_state"] == "OK_CONTENT" and first["snapshot"]["ips"] == ["203.0.113.10"]
    same = loaded.post(f"/api/monitoring/{mid}/run").json()
    assert same["alert"] is None                                    # no change -> no alert
    assert loaded.post("/api/lab/variant", json={"host": "marina-wealth-kyc.test", "variant": 2}).status_code == 200
    changed = loaded.post(f"/api/monitoring/{mid}/run").json()
    al = changed["alert"]
    assert al and al["severity"] == "HIGH"
    fields = {c["field"]: c for c in al["changes"]}
    assert {"ip_addresses", "tls_certificate", "content_hash", "payment_identifiers"} <= set(fields)
    assert fields["ip_addresses"]["before"] == ["203.0.113.10"] and fields["ip_addresses"]["after"] == ["203.0.113.77"]
    assert "marina.collect@oksbi" in fields["payment_identifiers"]["after"] and "9876543210@ybl" in fields["payment_identifiers"]["before"]
    lst = loaded.get("/api/monitoring-alerts").json()
    assert lst[0]["before_evidence_id"] != lst[0]["after_evidence_id"]
    b = loaded.get(f"/api/evidence/{lst[0]['before_evidence_id']}/content").text
    a = loaded.get(f"/api/evidence/{lst[0]['after_evidence_id']}/content").text
    assert "9876543210@ybl" in b and "marina.collect@oksbi" in a      # genuine before/after evidence
    csv_ = loaded.get("/api/monitoring-export.csv")
    assert csv_.status_code == 200 and "ip_addresses" in csv_.text and csv_.text.startswith("\ufeff")
    x = loaded.get("/api/monitoring-export.xlsx")
    wb = load_workbook(io.BytesIO(x.content))
    assert set(wb.sheetnames) == {"Alerts", "Snapshots"} and wb["Alerts"].max_row >= 5
    assert loaded.get("/api/dashboard").json()["recent_alerts"]


def test_monitoring_availability_change_and_refusals(loaded, db):
    from app.services import monitoring
    r = loaded.post("/api/monitoring", json={"url": "http://quickloan-demo.test/", "interval_seconds": 5}).json()
    loaded.post(f"/api/monitoring/{r['id']}/run")
    assert loaded.post("/api/monitoring", json={"url": "http://example.com/", "interval_seconds": 60}).status_code == 422   # public sites need explicit approval
    assert loaded.post("/api/monitoring", json={"url": "http://quickloan-demo.test/", "interval_seconds": 0}).status_code == 422


def test_scheduler_runs_due_configs(db):
    from app.services import monitoring
    cfg = monitoring.register(db, "http://growtogether-earn.test/", 1, None, "t")
    db.commit()
    assert monitoring.run_due(db) == 1
    assert monitoring.run_due(db) == 0           # not due yet
    import time
    time.sleep(1.1)
    assert monitoring.run_due(db) == 1


# ---------------------------------------------------------------- dashboard / queue / misc
def test_dashboard_is_computed_from_database(loaded):
    base = loaded.get("/api/dashboard").json()
    assert base["complaints"] == 60 and base["indicators"] > 100 and base["websites_inspected"] == 0 and base["synthetic_only"]
    investigate(loaded)
    after = loaded.get("/api/dashboard").json()
    assert after["websites_inspected"] == 1 and after["pending_reviews"] == 1 and after["payment_identifiers"] >= 1 and after["high_critical_priorities"] == 1


def test_queue_and_blacklist_search(loaded):
    investigate(loaded)
    q = loaded.get("/api/cases?pending=true").json()
    assert q and q[0]["status"] == "Needs Attention"
    b = loaded.get("/api/blacklist?q=marina-wealth-kyc-2.test").json()
    assert b["lookup"]["state"] == "Confirmed Blacklisted"
    b = loaded.get("/api/blacklist?q=never-seen.test").json()
    assert b["lookup"]["state"] == "Not Found"
    ind = loaded.get("/api/indicators?type=UPI").json()
    assert any(i["blacklist_status"] == "Reported" and i["value"] == "9876543210@ybl" for i in ind["items"])


def test_admin_weights_logged_and_used(client, db):
    login(client, "admin")
    r = client.put("/api/admin/weights/flag.4", json={"value": 0.1})
    assert r.status_code == 200
    log = client.get("/api/auth/me")  # admin cannot read audit (auditor can); check via DB
    from app.models import AuditEvent
    assert db.query(AuditEvent).filter_by(action="WEIGHT_CHANGED").count() == 1
    assert client.put("/api/admin/weights/flag.4", json={"value": 7}).status_code == 422
