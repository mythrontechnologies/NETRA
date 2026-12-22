"""C1 complaint import: CSV/XLSX, safe parsing, column mapping, duplicate detection."""
from __future__ import annotations

import csv
import hashlib
import io
import re
import unicodedata
import zipfile

from openpyxl import load_workbook
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Complaint, ComplaintImport
from .audit import audit

ALIASES = {
    "complaint_ref": ["acknowledgement number", "acknowledgment no", "ack no", "complaint id", "complaint_id",
                      "ncrp id", "ncrp complaint id", "complaint number", "complaint_ref", "reference"],
    "category": ["category", "crime category", "sub category", "subcategory", "crime type"],
    "narrative": ["crime additional information", "additional information", "complaint details", "narrative",
                  "description", "incident details"],
}
SUSPECT_HINTS = ["suspect", "accused", "fraudster"]
MAX_LEN = 20000
_FORMULA = re.compile(r"^[=+\-@\t\r]")


class ImportError_(ValueError):
    pass


def _norm(h: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFKC", str(h or "")).strip().lower())


def _check_xlsx_safety(data: bytes):
    s = get_settings()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            total = sum(i.file_size for i in z.infolist())
            if total > s.max_xlsx_uncompressed_bytes:
                raise ImportError_("Spreadsheet expands beyond the permitted size (possible decompression bomb)")
            comp = sum(i.compress_size for i in z.infolist()) or 1
            if total / comp > 200:
                raise ImportError_("Suspicious compression ratio (possible decompression bomb)")
            if len(z.infolist()) > 2000:
                raise ImportError_("Too many archive members")
    except zipfile.BadZipFile:
        raise ImportError_("File is not a valid XLSX archive")


def read_rows(filename: str, data: bytes) -> tuple[list[str], list[dict]]:
    s = get_settings()
    if len(data) > s.max_upload_bytes:
        raise ImportError_(f"File larger than {s.max_upload_bytes} bytes")
    name = filename.lower()
    rows: list[list] = []
    if name.endswith(".csv"):
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ImportError_("CSV must be UTF-8 encoded")
        if "\x00" in text:
            raise ImportError_("Binary content in CSV")
        csv.field_size_limit(MAX_LEN * 4)
        try:
            rows = list(csv.reader(io.StringIO(text)))
        except csv.Error as e:
            raise ImportError_(f"Malformed CSV: {e}")
    elif name.endswith(".xlsx"):
        _check_xlsx_safety(data)
        try:
            wb = load_workbook(io.BytesIO(data), read_only=True, data_only=True)  # formulas never evaluated
            ws = wb.worksheets[0]
            for i, r in enumerate(ws.iter_rows(values_only=True)):
                if i > s.max_upload_rows:
                    raise ImportError_("Too many rows")
                rows.append(list(r))
        except ImportError_:
            raise
        except Exception as e:
            raise ImportError_(f"Could not read XLSX: {type(e).__name__}")
    else:
        raise ImportError_("Only .csv and .xlsx files are accepted")
    rows = [r for r in rows if any(str(c or "").strip() for c in r)]
    if len(rows) < 2:
        raise ImportError_("File has no data rows")
    if len(rows) > s.max_upload_rows + 1:
        raise ImportError_("Too many rows")
    headers = [str(h or "").strip() for h in rows[0]]
    recs = []
    for r in rows[1:]:
        r = list(r) + [""] * (len(headers) - len(r))
        recs.append({headers[i]: ("" if r[i] is None else str(r[i])) for i in range(len(headers)) if headers[i]})
    return headers, recs


def suggest_mapping(headers: list[str]) -> dict:
    nh = {_norm(h): h for h in headers}
    m: dict = {"suspect_fields": []}
    for key, al in ALIASES.items():
        for a in al:
            if a in nh:
                m[key] = nh[a]
                break
    for n, h in nh.items():
        if any(k in n for k in SUSPECT_HINTS):
            m["suspect_fields"].append(h)
    return m


def import_file(db: Session, filename: str, data: bytes, user_id: int | None, mapping: dict | None = None,
                actor: str = "system") -> ComplaintImport:
    headers, recs = read_rows(filename, data)
    mp = {**suggest_mapping(headers), **(mapping or {})}
    for req in ("complaint_ref", "narrative"):
        if not mp.get(req) or mp[req] not in headers:
            raise ImportError_(f"Could not map required column '{req}'. Provide a column mapping. "
                               f"Columns found: {headers}")
    refs = [str(r.get(mp["complaint_ref"], "")).strip() for r in recs]
    syn = [x.upper().startswith("SYN-") for x in refs if x]
    if syn and any(syn) and not all(syn):
        raise ImportError_("File mixes SYNTHETIC (SYN-) and non-synthetic complaint IDs; refused")
    is_syn = bool(syn) and all(syn)
    imp = ComplaintImport(filename=filename[:300], file_sha256=hashlib.sha256(data).hexdigest(), uploaded_by=user_id,
                          column_map=mp, is_synthetic=is_syn, total_rows=len(recs))
    db.add(imp)
    db.flush()
    seen_hash: dict[str, str] = {}
    issues = []
    for h, c in db.query(Complaint.row_hash, Complaint.complaint_ref).all():
        seen_hash[h] = c
    existing = {r[0] for r in db.query(Complaint.complaint_ref).all()}
    in_file: set[str] = set()
    for i, rec in enumerate(recs, start=2):
        ref = str(rec.get(mp["complaint_ref"], "")).strip()
        narr = str(rec.get(mp["narrative"], ""))
        if not ref or len(ref) > 80 or not narr.strip():
            imp.invalid_rows += 1
            issues.append({"row": i, "issue": "Missing or invalid complaint ID / narrative"})
            continue
        narr = unicodedata.normalize("NFC", narr)[:MAX_LEN]
        sus = "\n".join(f"{f}: {str(rec.get(f, '')).strip()}" for f in mp["suspect_fields"]
                        if str(rec.get(f, "")).strip())
        sus = unicodedata.normalize("NFC", sus)[:MAX_LEN]
        rh = hashlib.sha256((_norm(narr) + "|" + _norm(sus)).encode()).hexdigest()
        if ref in existing or ref in in_file:
            imp.duplicate_rows += 1
            issues.append({"row": i, "complaint_ref": ref, "issue": "Duplicate complaint ID"})
            continue
        if rh in seen_hash:
            imp.duplicate_rows += 1
            issues.append({"row": i, "complaint_ref": ref,
                           "issue": f"Duplicate content of {seen_hash[rh]} (different ID)"})
            continue
        if any(_FORMULA.match(str(v)) for v in rec.values()):
            issues.append({"row": i, "complaint_ref": ref,
                           "issue": "Cell begins with =,+,-,@ ; stored as text, neutralised on export"})
        db.add(Complaint(complaint_ref=ref, import_id=imp.id, row_number=i, original_record=rec,
                         category=str(rec.get(mp.get("category", ""), ""))[:200], narrative=narr,
                         suspect_details=sus, row_hash=rh, is_synthetic=is_syn))
        in_file.add(ref)
        seen_hash[rh] = ref
        imp.new_rows += 1
    imp.issues = issues[:500]
    audit(db, actor, "COMPLAINT_IMPORT", f"import:{imp.id}",
          {"file": filename, "sha256": imp.file_sha256, "new": imp.new_rows, "dup": imp.duplicate_rows,
           "invalid": imp.invalid_rows, "synthetic": is_syn})
    db.flush()
    return imp
