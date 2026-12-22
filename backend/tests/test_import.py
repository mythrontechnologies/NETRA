import io
import zipfile

import pytest
from openpyxl import Workbook, load_workbook

from app.models import Complaint, ComplaintImport, Indicator
from app.seed import generate_samples
from app.services import importer, reports
from tests.helpers import login


def xlsx(rows, headers=("Acknowledgement Number", "Crime Additional Information", "Suspect Mobile")):
    wb = Workbook()
    ws = wb.active
    ws.append(list(headers))
    for r in rows:
        ws.append(r)
    b = io.BytesIO()
    wb.save(b)
    return b.getvalue()


def test_sample_xlsx_import_stats_and_duplicates(db, tmp_path):
    f = generate_samples(tmp_path)
    imp = importer.import_file(db, "s.xlsx", f["xlsx"].read_bytes(), None)
    assert imp.total_rows == 62 and imp.new_rows == 60 and imp.duplicate_rows == 2 and imp.is_synthetic
    kinds = [i["issue"] for i in imp.issues]
    assert any("Duplicate complaint ID" in k for k in kinds) and any("Duplicate content" in k for k in kinds)
    c = db.query(Complaint).filter_by(complaint_ref="SYN-2026-000001").one()
    assert c.original_record["Acknowledgement Number"] == "SYN-2026-000001" and "marina-wealth-kyc.test" in c.narrative
    assert c.suspect_details and "Suspect Mobile" in c.suspect_details


def test_csv_and_xlsx_equivalent(db, tmp_path):
    f = generate_samples(tmp_path)
    a = importer.import_file(db, "s.csv", f["csv"].read_bytes(), None)
    assert a.new_rows == 60 and a.duplicate_rows == 2
    b = importer.import_file(db, "s.xlsx", f["xlsx"].read_bytes(), None)  # re-import: all duplicates
    assert b.new_rows == 0 and b.duplicate_rows == 62


def test_manual_column_mapping_and_missing_required_column(db):
    data = xlsx([["X-1", "scam at evil.test", "9000011111"]], headers=("Ref", "Story", "Phone"))
    with pytest.raises(importer.ImportError_):
        importer.import_file(db, "a.xlsx", data, None)
    imp = importer.import_file(db, "a.xlsx", data, None, {"complaint_ref": "Ref", "narrative": "Story"})
    assert imp.new_rows == 1 and not imp.is_synthetic


def test_mixed_synthetic_and_real_ids_refused(db):
    data = xlsx([["SYN-1", "a text one", ""], ["REAL-2", "another text", ""]])
    with pytest.raises(importer.ImportError_, match="mixes SYNTHETIC"):
        importer.import_file(db, "m.xlsx", data, None)


@pytest.mark.parametrize("name,data,msg", [
    ("x.exe", b"MZ", "Only .csv"),
    ("bad.xlsx", b"not a zip", "valid XLSX"),
    ("empty.csv", b"a,b\n", "no data rows"),
    ("bin.csv", b"a,b\n\x00\x01,2\n", "Binary"),
])
def test_malformed_uploads(db, name, data, msg):
    with pytest.raises(importer.ImportError_, match=msg):
        importer.import_file(db, name, data, None)


def test_decompression_bomb_rejected(db, monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "max_xlsx_uncompressed_bytes", 100_000)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", "x")
        z.writestr("xl/big.bin", b"0" * 5_000_000)
    with pytest.raises(importer.ImportError_, match="decompression bomb|expands"):
        importer.import_file(db, "bomb.xlsx", buf.getvalue(), None)


def test_oversized_file_rejected(db, monkeypatch):
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "max_upload_bytes", 1000)
    with pytest.raises(importer.ImportError_, match="larger"):
        importer.import_file(db, "big.csv", b"a,b\n" + b"1,2\n" * 1000, None)


def test_formula_injection_stored_as_text_and_neutralised_on_export(db, client, tmp_path):
    f = generate_samples(tmp_path)
    imp = importer.import_file(db, "e.csv", f["edge"].read_bytes(), None)
    assert imp.new_rows == 1 and imp.invalid_rows == 1
    assert any("neutralised" in i["issue"] for i in imp.issues)
    c = db.query(Complaint).filter_by(complaint_ref="SYN-2026-800001").one()
    assert c.narrative.startswith("=HYPERLINK")  # original preserved verbatim in the DB
    assert reports.safe_cell("=1+1") == "'=1+1" and reports.safe_cell("@SUM(A1)") == "'@SUM(A1)" and reports.safe_cell("-2+3") == "'-2+3"
    x = reports.to_xlsx({"t": (["a"], [["=HYPERLINK(\"http://evil\")"], ["+cmd|' /C calc'!A0"], ["ok"]])})
    ws = load_workbook(io.BytesIO(x)).active
    vals = [c.value for c in ws["A"]][1:]
    assert vals[0].startswith("'=") and vals[1].startswith("'+") and vals[2] == "ok"
    assert all(c.data_type != "f" for row in ws.iter_rows() for c in row)  # no formula cells
    csvb = reports.to_csv(["a"], [["=1+1"]]).decode()
    assert "'=1+1" in csvb


def test_extraction_after_import_creates_indicators_with_provenance(db, client, tmp_path):
    login(client)
    f = generate_samples(tmp_path)
    r = client.post("/api/complaints/import", files={"file": ("s.xlsx", f["xlsx"].read_bytes())}, data={"mapping": "{}"})
    assert r.status_code == 200 and r.json()["extraction"]["extracted"] == 60
    cid = client.get("/api/complaints?q=SYN-2026-000001").json()["items"][0]["id"]
    d = client.get(f"/api/complaints/{cid}").json()
    assert d["indicators"]
    for i in d["indicators"]:
        txt = d["complaint"]["narrative"] if i["source_field"] == "narrative" else d["complaint"]["suspect_details"]
        assert txt[i["span_start"]:i["span_end"]] == i["raw_value"]


def test_import_endpoint_rejects_garbage_with_422(client):
    login(client)
    r = client.post("/api/complaints/import", files={"file": ("x.xlsx", b"garbage")}, data={"mapping": "{}"})
    assert r.status_code == 422
    r = client.post("/api/complaints/import", files={"file": ("x.csv", b"Acknowledgement Number,Crime Additional Information\nA,b\n")}, data={"mapping": "[1]"})
    assert r.status_code == 422
