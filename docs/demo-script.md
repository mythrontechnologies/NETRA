# 24-step demo script (all synthetic)

Prep: run the app on port 8000, sign in as `admin`, Administration → *Reset and reseed*, sign in again, *Pre-inspect lab sites*.

1. Show banners: SYNTHETIC DATA ONLY and AI mode (state honestly which applies).
2. As `analyst1`: Complaint import → upload the generated sample XLSX (60 new + 2 duplicate rows); show duplicates flagged.
3. Complaints list → open `SYN-2026-000001`; show highlighted spans (URL, UPI, phone, Telegram) and a Tamil complaint.
4. Indicators → filter UPI; show the repeated payment ID.
5. Domains → `marina-wealth-kyc.test` status "Previously Reported"; show history.
6. Blacklist search → `marina-wealth-kyc-2.test` (Confirmed Blacklisted) vs an unknown domain (Not Found/Unknown, explain neither is "safe").
7. Investigations → inspect `marina-wealth-kyc.test`; open the workspace.
8. Walk the three columns: screenshot, access state, redirect chain.
9. Payment methods: UPI, decoded QR, gateway; gateway indicator Yes (synthetic list).
10. Red flags 14/28 applicable criteria triggered = 50 %, with a Not Assessed item.
11. Evidence-linked reasons; weak indicators at half weight; open *Risk assessment* tab for the full calculation.
12. Forensic tab: compare with `marina-wealth-kyc-2.test` (technical correlation, not ownership).
13. Infrastructure: shared nameserver/tracker/ASN.
14. `kaveri-bank-login.test`: bank-lookalike with credential form → floor 80 shown.
15. `growtogether-earn.test` (MLM-style) vs `growtogether-legit.test` and other counter-examples scoring Low/Whitelisted.
16. Inspect `http://169.254.169.254/` and a lab `/to-private` redirect: refused (BLOCKED); show access state, never "safe".
17. Evidence vault: Verify integrity (all hashes match, custody intact); view custody log.
18. As `analyst1`: Propose Scam with reason code; try to Verify as same user (blocked).
19. As `verifier1`: Verify Scam.
20. Reports tab: generate investigation PDF and XLSX.
21. Prepare draft notice; show it is DRAFT; as `approver1` record approval; domain becomes Previously Actioned.
22. Monitoring: register `marina-wealth-kyc.test`, Run now (baseline), *Switch lab variant*, Run now → alert; export XLSX.
23. Alerts: acknowledge; open before/after evidence.
24. Administration: connectors all disabled without authorisation, audit log with hash-chain intact; close with the Implemented/Partial/Deferred status table.

Not demonstrable (Deferred): certificate-transparency replay, live NCRP/bank connectors, phishing-kit analysis.
