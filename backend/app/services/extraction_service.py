"""Three-layer extraction pipeline orchestration for a complaint."""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..extraction import deterministic as det
from ..extraction import llm as llmmod
from ..models import Complaint, Indicator, LLMExtraction
from .audit import audit


def run_extraction(db: Session, complaint: Complaint, actor: str = "system", use_llm: bool = True,
                   transport=None) -> dict:
    fields = {"narrative": complaint.narrative or "", "suspect_details": complaint.suspect_details or ""}
    db.query(Indicator).filter_by(complaint_id=complaint.id).delete()
    ents: list[det.Entity] = []
    for fname, text in fields.items():
        ents += det.dedupe(det.extract(text, fname))

    rec = None
    if use_llm:
        res = llmmod.call_model(fields, transport=transport)
        res = llmmod.validate(res, fields, ents)
    else:
        res = llmmod.LLMResult(mode=llmmod.MODE_FALLBACK)
    if res.mode != llmmod.MODE_FALLBACK or use_llm:
        rec = LLMExtraction(complaint_id=complaint.id, mode=res.mode, model=res.model, prompt_sha256=res.prompt_sha,
                            raw_response=res.raw[:20000], parsed=res.parsed, accepted_count=len(res.entities),
                            rejected=res.rejected, suggested_categories=res.categories,
                            relationships_found=res.relationships, explanation=res.explanation,
                            injection_flags=res.injection_flags, latency_ms=res.latency_ms, error=res.error[:2000])
        db.add(rec)
        db.flush()
    allents = ents + res.entities
    for e in allents:
        db.add(Indicator(complaint_id=complaint.id, type=e.type, raw_value=e.raw, normalized_value=e.normalized[:600],
                         method=e.method, source_field=e.field, span_start=e.start, span_end=e.end,
                         confidence=e.confidence, uncertainty=e.uncertainty, needs_review=e.needs_review,
                         context=e.context, extraction_id=rec.id if rec and e.method == "LLM" else None))
    if res.injection_flags:  # injection attempts are themselves evidence (blueprint 12.4)
        audit(db, actor, "PROMPT_INJECTION_TEXT_DETECTED", f"complaint:{complaint.complaint_ref}",
              {"flags": res.injection_flags})
    complaint.extraction_state = "DONE"
    audit(db, actor, "EXTRACTION_RUN", f"complaint:{complaint.complaint_ref}",
          {"mode": res.mode, "deterministic": len(ents), "llm_accepted": len(res.entities),
           "llm_rejected": len(res.rejected)})
    db.flush()
    return {"mode": res.mode, "deterministic": len(ents), "llm_accepted": len(res.entities),
            "llm_rejected": len(res.rejected), "injection_flags": res.injection_flags}
