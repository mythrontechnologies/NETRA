"""C7 explainable risk scoring (pure functions; no DB, no I/O).

S_d = 100[1 - Π(1 - w_i·x_i)]   P = 100[1 - Π_d(1 - α_d·S_d/100)]  (blueprint 11.1)

Rules implemented on top of the formula:
* Three tiers — DIRECT (full weight), WEAK (half weight until corroborated by a genuinely independent evidence
  family), CONTEXTUAL (displayed, never increases criticality).
* Independence: two indicators corroborate each other only if their evidence *families* differ AND they do not
  derive from the same underlying observation (obs_key).
* De-duplication: one (family, obs_key) is counted once; later copies are shown with counted=False.
* Unknown is not zero: a check that could not be evaluated is NOT_ASSESSED. A dimension with no evaluable check is
  NOT ASSESSED and is left out of P (neither assumed low nor high).
"""
from __future__ import annotations

from dataclasses import dataclass, field

DIMENSIONS = ["domain", "website", "payment", "infrastructure", "intelligence"]
DEFAULT_ALPHA = {"domain": 0.5, "website": 0.8, "payment": 0.7, "infrastructure": 0.4, "intelligence": 0.9}
LEVELS = [(80, "Critical"), (60, "High"), (30, "Medium"), (0, "Low")]
DIRECT, WEAK, CONTEXTUAL = "DIRECT", "WEAK", "CONTEXTUAL"
FIRED, NOT_FIRED, NOT_ASSESSED = "FIRED", "NOT_FIRED", "NOT_ASSESSED"

FAMILIES = {
    "page_content": "Visible text, claims and form structure observed in the captured page",
    "page_code": "Scripts / static code of the captured page (static reading, not runtime behaviour)",
    "payment_artefact": "Payment identifiers, gateways and links extracted from the page",
    "dns_registration": "Registration (RDAP/WHOIS) and DNS data",
    "hosting_network": "IP, ASN, hosting provider, CDN",
    "tls_certificate": "TLS certificate data",
    "url_lexical": "String properties of the domain / URL",
    "complaint_context": "Complaint narratives and categories",
    "local_intelligence": "Local blacklist / repeat-indicator records",
    "visual_similarity": "Screenshot / favicon / template similarity to other captures",
}


@dataclass
class Ind:
    id: str
    dimension: str
    description: str
    weight: float
    tier: str
    family: str
    obs_key: str
    state: str = FIRED
    confidence: float = 1.0
    evidence_id: int | None = None
    reason: str = ""


@dataclass
class Contribution:
    indicator_id: str
    dimension: str
    description: str
    evidence_id: int | None
    family: str
    tier: str
    original_weight: float
    effective_weight: float
    detector_confidence: float
    corroboration_ref: str
    contribution: float
    counted: bool
    reason: str


@dataclass
class RiskResult:
    dimension_scores: dict
    priority: float | None
    base_priority: float | None
    level: str
    floors_applied: list
    contributions: list[Contribution]
    coverage: dict
    inconclusive: bool
    weights_version: str = "expert-prior-v1"


def level_for(p: float | None) -> str:
    if p is None:
        return "NOT ASSESSED"
    for lo, name in LEVELS:
        if p >= lo:
            return name
    return "Low"


def _score(factors: list[float]) -> float:
    prod = 1.0
    for f in factors:
        prod *= 1 - f
    return 100 * (1 - prod)


def resolve(inds: list[Ind]) -> list[Contribution]:
    """Apply de-duplication, tier and corroboration rules; returns per-indicator effective weights."""
    fired = [i for i in inds if i.state == FIRED]
    out: list[Contribution] = []
    seen: dict[tuple, str] = {}
    unique: list[Ind] = []
    for i in sorted(fired, key=lambda x: -x.weight * x.confidence):  # strongest copy of a duplicate wins
        key = (i.family, i.obs_key)
        if key in seen:
            out.append(Contribution(i.id, i.dimension, i.description, i.evidence_id, i.family, i.tier, i.weight, 0.0,
                                    i.confidence, f"duplicate of {seen[key]}", 0.0, False,
                                    f"Same underlying observation already counted via {seen[key]}; not counted again."))
            continue
        seen[key] = i.id
        unique.append(i)
    for i in unique:
        if i.tier == CONTEXTUAL:
            out.append(Contribution(i.id, i.dimension, i.description, i.evidence_id, i.family, i.tier, i.weight, 0.0,
                                    i.confidence, "", 0.0, False,
                                    "Contextual signal: shown for the officer, cannot independently raise criticality."))
            continue
        if i.tier == DIRECT:
            out.append(Contribution(i.id, i.dimension, i.description, i.evidence_id, i.family, i.tier, i.weight, i.weight,
                                    i.confidence, "", 0.0, True, i.reason or "Directly observed artefact."))
            continue
        # WEAK: corroborated only by a counted, non-contextual indicator from a different family and observation
        corr = [o for o in unique if o is not i and o.tier != CONTEXTUAL and o.family != i.family and o.obs_key != i.obs_key]
        if corr:
            best = max(corr, key=lambda o: o.weight * o.confidence)
            out.append(Contribution(i.id, i.dimension, i.description, i.evidence_id, i.family, i.tier, i.weight, i.weight,
                                    i.confidence, f"{best.id} ({best.family})", 0.0, True,
                                    (i.reason + " " if i.reason else "") + f"Weak indicator at full weight: corroborated by independent family '{best.family}'."))
        else:
            out.append(Contribution(i.id, i.dimension, i.description, i.evidence_id, i.family, i.tier, i.weight, i.weight / 2,
                                    i.confidence, "", 0.0, True,
                                    (i.reason + " " if i.reason else "") + "Weak indicator at half weight: no independent corroboration."))
    return out


def compute(inds: list[Ind], alphas: dict | None = None, floor_ctx: dict | None = None) -> RiskResult:
    alphas = {**DEFAULT_ALPHA, **(alphas or {})}
    contribs = resolve(inds)
    by_ind = {i.id: i for i in inds}
    dim_scores: dict[str, float | None] = {}
    evaluable = {d: [i for i in inds if i.dimension == d and i.state in (FIRED, NOT_FIRED)] for d in DIMENSIONS}
    for d in DIMENSIONS:
        if not evaluable[d]:
            dim_scores[d] = None  # NOT ASSESSED
            continue
        facs = [(c.effective_weight * c.detector_confidence, c) for c in contribs if c.dimension == d and c.counted]
        full = _score([f for f, _ in facs])
        dim_scores[d] = round(full, 1)
        for f, c in facs:  # marginal contribution = drop-one difference
            c.contribution = round(full - _score([g for g, o in facs if o is not c]), 1)
    assessed = [d for d in DIMENSIONS if dim_scores[d] is not None]
    base = None
    if assessed:
        prod = 1.0
        for d in assessed:
            prod *= 1 - alphas[d] * dim_scores[d] / 100
        base = round(100 * (1 - prod), 1)
    pr = base
    floors = []
    fc = floor_ctx or {}
    if fc.get("impersonates_bank_or_gov") and fc.get("credential_or_payment_form"):
        floors.append({"floor": 80, "rule": "Bank/government impersonation with a credential or payment form"})
    if fc.get("payment_id_complaint_count", 0) >= 3:
        floors.append({"floor": 70, "rule": f"Payment identifier repeated across {fc['payment_id_complaint_count']} complaints"})
    if fc.get("digital_arrest_or_legal_threat"):
        floors.append({"floor": 70, "rule": "Digital-arrest or legal-threat content observed"})
    if floors:
        fl = max(f["floor"] for f in floors)
        pr = max(pr if pr is not None else 0, fl)
    total_checks = len(inds)
    ev_checks = sum(1 for i in inds if i.state in (FIRED, NOT_FIRED))
    web_missing = dim_scores["website"] is None
    inconclusive = (pr is None) or (web_missing and (pr is None or pr < 30))
    level = level_for(pr)
    if inconclusive and pr is not None and level == "Low":
        level = "INCONCLUSIVE"  # blocked / unassessed page must never read as low risk
    if pr is None:
        level = "NOT ASSESSED"
    cov = {"dimensions_assessed": assessed, "dimensions_not_assessed": [d for d in DIMENSIONS if d not in assessed],
           "checks_total": total_checks, "checks_evaluated": ev_checks,
           "not_assessed_checks": [{"id": i.id, "reason": i.reason} for i in inds if i.state == NOT_ASSESSED],
           "evidence_coverage_pct": round(100 * ev_checks / total_checks, 1) if total_checks else None}
    return RiskResult(dim_scores, pr, base, level, floors, contribs, cov, inconclusive)
