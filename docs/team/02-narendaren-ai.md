# Member 2: Narendaren, AI, intelligence and processing engineer

Area branch: `member-2/ai-scoring`. Read `ARCHITECTURE.md` (AI flow diagram, seams) and `WORKFLOW.md` first.

## Ownership
`backend/app/extraction/**` (`deterministic.py`, `llm.py`), `services/{extraction_service,classify,risk,indicators,payments,brands,intel,htmlanalysis}.py`, tests `test_extraction.py`, `test_risk.py`, plus a new `backend/tests/ai/` folder.

## What already exists (verified in code)
- Deterministic extraction (`deterministic.extract(text, field_name) -> list[Entity]`) with exact spans, Tamil digit folding, URL/UPI/phone/email/social handles.
- Local LLM layer (`llm.py`): proposal only, local endpoint only (`NETRA_LLM_BASE_URL`, default Ollama `qwen2.5:3b-instruct`, temperature 0), span-checked entities, type allow-list, prompt-injection flags, three modes `LOCAL MODEL ACTIVE / DETERMINISTIC FALLBACK / MODEL UNAVAILABLE`. Tested **only with mocks**; no real model run; Tamil quality unmeasured.
- Risk engine (`risk.py`): pure, 5 dimensions, tiers DIRECT/WEAK/CONTEXTUAL, floors, `NOT ASSESSED`, blueprint worked example (94.5) as a test. Weights are expert priors, **uncalibrated**.
- Payments (`payments.py`): UPI and crypto (checksummed) extraction, QR via zxing (no OCR), 16 red flags, gateway indicator.
- Classification (`classify.py`): website type + fraud label list.
- Note: "payment integration" in the brief = this payment-intelligence module. There is no payment gateway to integrate; if you believe one is required, raise it as a question to master before writing code.

## Tasks

### T2-1 Real-model run and honest evaluation (P0)
- Objective: replace "mocked only" with measured behaviour.
```bash
ollama pull qwen2.5:3b-instruct
cd backend && source .venv/bin/activate
NETRA_LLM_ENABLED=true NETRA_LLM_BASE_URL=http://127.0.0.1:11434/v1 pytest -q tests/test_extraction.py
```
- Then run `llm.py` on 20 hand-written complaints (10 Tamil, 5 Tanglish, 5 English; synthetic, no real victim data) and record per-entity precision/recall and every hallucinated entity the span check rejected.
- Output: `docs/ai-eval.md` (owner Dinakaran for docs/, so open the PR with Dinakaran as reviewer) containing the table, the model, hardware, and failures. Do not state accuracy you did not measure.
- Acceptance: eval set committed under `backend/tests/ai/data/`, reproducible command, results table with real numbers.

### T2-2 Golden-set regression test (P0)
- File: `backend/tests/ai/test_golden_extraction.py` with data in `backend/tests/ai/data/golden.json` (list of `{"text": ..., "expected": [{"type": ..., "normalized": ...}]}`).
- Complete starting code (uses the real API in `deterministic.py`; run `pytest -q tests/ai` from `backend/`):
```python
import json
from pathlib import Path

import pytest

from app.extraction import deterministic as det

DATA = Path(__file__).parent / "data" / "golden.json"


def _cases():
    return json.loads(DATA.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", _cases(), ids=lambda c: c["id"])
def test_golden(case):
    es = det.extract(case["text"])
    got = {(e.type, e.normalized) for e in es}
    want = {(x["type"], x["normalized"]) for x in case["expected"]}
    assert want <= got, f"missing: {want - got}"
    for e in es:  # exact-span guarantee must hold for every entity
        assert case["text"][e.start:e.end] == e.raw
```
  Seed `golden.json` by copying the three constants (`TA`, `EN`, `RTA`) and expectations already asserted in `tests/test_extraction.py`, then grow it.
- Acceptance: at least 30 cases, no case copied from real complaints.

### T2-3 Score calibration plan, not calibration (P1)
- No labelled data exists, so do **not** tune weights. Write `docs/ai-calibration-plan.md`: what labels are needed, how many, how to split, what metric (e.g. precision of High/Critical), and how `WeightConfig` (admin `/api/admin/weights`) would be updated. Add unit tests in `test_risk.py` for each floor rule and the INCONCLUSIVE rule if missing (check first: `grep -n "floor\|INCONCLUSIVE" backend/tests/test_risk.py`).
- Acceptance: plan reviewed by Shiv (schema) and Dinakaran (docs); added tests pass.

### T2-4 LLM output validation hardening (P1)
- Add tests in `backend/tests/ai/test_llm_validation.py` using `httpx.MockTransport` (same pattern as `tests/test_extraction.py`): model returns (a) entity whose span is not in the source, (b) type outside `ALLOWED_TYPES`, (c) malformed JSON, (d) text containing an injection instruction. Expected: entity dropped / mode falls back / injection flag set, and the LLM can never change a status or score.
- Acceptance: four tests pass; any bug found is fixed in `llm.py` in the same PR.

## Testing requirements
Extraction accuracy (golden set), classification validation (`classify` unit tests with fixture analyses), risk tests (`test_risk.py`), LLM output validation (T2-4), payment tests (add cases for invalid UPI/crypto checksums if missing).

## Integration points
- Shiv: any new `Indicator`/`LLMExtraction` column needs a migration from Shiv. Do not edit `models.py`.
- Dinakaran: you consume `inspector` output only through its return values; never fetch URLs yourself.
- Yuvaa: score/evidence payload fields shown in the UI come from `api/cases.py` (Shiv); tell both when a field name changes.

## Completion criteria
T2-1 to T2-4 merged; `docs/status.md` rows for "Local-LLM extraction" updated only to what the measured run supports.

## Progress questions (ask me with evidence)
1. What did the real-model run print? Paste output and the model's tokens/sec on your machine.
2. Why `qwen2.5:3b-instruct`, and did you compare any alternative on Tamil text?
3. Walk through one complaint end to end: which entities came from regex, which from the model, which were rejected and why.
4. How is `P` computed for the blueprint example and what happens when the website dimension is NOT ASSESSED?
5. How do you detect a hallucinated entity, and what stops prompt injection from changing a score?
6. Which payment red flags are weakest and why?
