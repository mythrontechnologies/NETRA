# User guide

**Roles.** L1 analyst: import, extract, inspect, review, *propose* Scam. L2 verifier: *verify* Scam (never their own proposal), draft notices, set domain status. Supervisor: reopen cases. DIG approver: record notice approval. Admin: users, connectors, weights, demo reset. Auditor: read-only incl. audit log.

**Banners.** Top bar: AI mode (`LOCAL MODEL ACTIVE` / `DETERMINISTIC FALLBACK` / `MODEL UNAVAILABLE`) and `SYNTHETIC DATA ONLY`. English/Tamil toggle covers navigation and headings; page body text is English (partial).

**Screens.** Dashboard · Complaint import · Complaints (+ detail with highlighted source spans) · Indicators · Domains (+ history) · Blacklist search · Investigations (inspect a URL; list) · **Investigation workspace** · Payment intelligence · Infrastructure · Monitoring · Alerts · Evidence vault · Verification queue · Notices · Administration.

**Workspace (three columns).** Left: complaint narrative with extracted spans, indicator list. Centre: screenshot, access state, redirect chain, domain/blacklist intelligence, payment methods, observations labelled DIRECT / STATIC_CODE / DERIVED, technical correlation. Right: priority score and level with dimension bars, evidence-linked reasons (weight, tier, confidence, evidence id), 16 payment red flags (Triggered / Not triggered / Not applicable / Not assessed; denominator = applicable criteria only), coverage and what was *not* checked, proposed classifications, advisory recommended action, human-verification controls and decision log. Tabs: Forensic analysis (forms, claims, fingerprints, scripts, side-by-side comparison), Risk assessment (full calculation table), Reports.

**Reading scores.** The number is an investigation-priority score, not a probability of fraud. Detector confidence is per indicator; classification confidence is "not calibrated" in Stage 1. `NOT ASSESSED` means the information was unavailable and is never counted as zero. A blocked, CAPTCHA'd or down site yields `INCONCLUSIVE` rather than Low.

**Decision flow.** Analyst reviews evidence → *Confirm Suspicious* or *Propose Scam* (reason code required) → a different L2 officer *Verifies* (needs two independent evidence families) or rejects → verified Scam allows a notice **draft** → DIG approver records approval → domain becomes "Previously Actioned". Nothing is sent externally.

**Reports.** PDF/DOCX/CSV/XLSX: investigation summary, website intelligence, payment intelligence, evidence manifest, change monitoring. Evidence ZIP export with manifest and hashes.
