import pytest

from app.models import Complaint, Domain
from tests.helpers import login


@pytest.mark.parametrize("path", ["/api/complaints", "/api/indicators", "/api/domains", "/api/evidence"])
def test_total_header_present(client, path):
    login(client)
    r = client.get(path)
    assert r.status_code == 200
    body = r.json()
    if isinstance(body, list):
        expected = len(body)
    else:
        expected = body.get("total", len(body["items"]))
    assert r.headers["x-total-count"] == str(expected)


def test_domains_default_limit_offset_and_clamp(client, db):
    seeded = db.query(Domain).count()
    db.add_all([Domain(name=f"d{i}.test", registered_domain=f"d{i}.test") for i in range(305)])
    db.commit()
    login(client)

    r = client.get("/api/domains")
    assert set(r.json()) == {"states", "blacklist_states", "items"}
    assert len(r.json()["items"]) == 300 and r.headers["x-total-count"] == str(seeded + 305)

    r = client.get("/api/domains?limit=2&offset=1")
    assert [d["name"] for d in r.json()["items"]] == ["d303.test", "d302.test"]

    assert len(client.get("/api/domains?limit=9999").json()["items"]) == 300
    assert len(client.get("/api/domains?limit=0&offset=-5").json()["items"]) == 1
