# Requirement traceability — PROVISIONAL

**The official Police problem-statement PDF was not supplied to this build.** The B(a)–B(p) labels below are *not* verified against it. The blueprint states that an external review reported the official items as (a)–(p) with periodic monitoring as (p); beyond that, this document does **not** assert what (a)–(o) say. Rows are therefore organised by capability, linked to the blueprint's R-numbers where the blueprint names them, and each needs mapping to the official letter once the PDF is available (blueprint Deliverable 2).

| Capability | Blueprint ref | Official B(·) | Where implemented | Verification |
|---|---|---|---|---|
| NCRP-style XLSX/CSV import, duplicates, Unicode | R01, R02 | unmapped | `services/importer.py`, Import screen | `tests/test_import.py` |
| Indicator extraction (URL, domain, UPI, phone, e-mail, handles), Tamil | R02–R13 | unmapped | `extraction/`, `extraction_service.py` | `tests/test_extraction.py` |
| Local LLM for contextual analysis with fallback | Section D (per review) | unmapped | `extraction/llm.py` | mocked endpoint tests; **live model not run** |
| Previously-seen / domain & blacklist status | R15, R16 | unmapped | `services/intel.py` | `tests/test_workflow.py` |
| Domain, DNS, certificate, hosting enrichment (lab fixtures) | R26–R33 | unmapped | `services/intel.py` lab connector | workflow tests; fixtures are synthetic |
| Safe website inspection, screenshot, redirects, CAPTCHA/login handling | R20, Deliv. 12 | unmapped | `services/ssrf.py`, `inspector.py` | `tests/test_security.py` (44) |
| Payment methods, gateway indicator, QR, red flags | R35–R37 | unmapped | `services/payments.py` | workflow/risk tests |
| Risk scoring and explanation | R38, Deliv. 11 | unmapped | `services/risk.py` | `tests/test_risk.py` (blueprint example) |
| Correlation / clone comparison | R39, R41 | unmapped | `htmlanalysis.py`, `dossier.py` | workflow tests |
| Human review, two-person verification | R40 | unmapped | `services/review.py` | workflow tests |
| Evidence hashing, manifest, custody | R42 | unmapped | `services/evidence.py` | security tests |
| Notice drafts (approval by DIG role) | R43 | unmapped | `services/reports.py`, Notices | workflow tests |
| Periodic monitoring and change alerts — "(p)" per review | R44, R45 | (p) *reported, unverified* | `services/monitoring.py` | workflow tests |
| Reports PDF/DOCX/CSV/XLSX | R46 | unmapped | `services/reports.py` | workflow tests |
| Section C output-table fields (domain state, blacklist state, red flags vs applicable criteria, action, gateway indicator) | Deliv. 9.1 | unmapped | `services/dossier.py`, Dashboard | workflow tests |

Requirements not implemented are listed in [status.md](status.md).
