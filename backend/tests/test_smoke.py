from tests.helpers import login


def test_login_and_dashboard(client):
    login(client)
    r = client.get("/api/dashboard")
    assert r.status_code == 200 and r.json()["complaints"] == 0


def test_full_flow_samples(client, db, tmp_path):
    from app.seed import generate_samples
    login(client)
    f = generate_samples(tmp_path)
    r = client.post("/api/complaints/import", files={"file": ("s.xlsx", f["xlsx"].read_bytes())}, data={"mapping": "{}"})
    assert r.status_code == 200, r.text
    imp = r.json()["import"]
    print(imp["new_rows"], imp["duplicate_rows"])
    r = client.post("/api/investigations", json={"url": "http://marina-wealth-kyc.test/"})
    assert r.status_code == 200, r.text
    cid = r.json()["case_id"]
    full = client.get(f"/api/cases/{cid}").json(); d = full["dossier"]
    print(d["access_state"], d["access_detail"], full["capture"]["network"].get("blocked"), [(e["kind"]) for e in full["evidence"]])
    import json
    print(json.dumps({k: d[k] for k in ["domain_status", "blacklist_status", "payment_mode", "illegal_unauthorised_gateway_indicator", "applicable_criteria", "triggered_criteria", "red_flag_percentage", "payment_risk_score", "overall_risk_level", "investigation_priority", "dimension_scores", "fraud_type", "website_type"]}, indent=1))
    assert d["investigation_priority"] != "NOT ASSESSED"
