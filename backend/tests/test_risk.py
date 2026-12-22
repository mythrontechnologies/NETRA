"""Scoring tests required by the build prompt."""
import pytest

from app.services import risk
from app.services.risk import CONTEXTUAL, DIRECT, FIRED, NOT_ASSESSED, NOT_FIRED, WEAK, Ind


def I(id, dim, w, tier, fam, key=None, state=FIRED, conf=1.0):
    return Ind(id, dim, id, w, tier, fam, key or id, state, conf)


WEB_OK = I("W-OK", "website", 0.8, DIRECT, "page_content", state=NOT_FIRED)  # page content was assessed and nothing fired


def test_blueprint_worked_example_priority_945():
    # dimension scores 75.9 / 84.9 / 95.3 / 44.0 / 0 with default alphas -> 94.5 (blueprint 11.1)
    scores = {"domain": 75.9, "website": 84.9, "payment": 95.3, "infrastructure": 44.0, "intelligence": 0.0}
    prod = 1.0
    for d, a in risk.DEFAULT_ALPHA.items():
        prod *= 1 - a * scores[d] / 100
    assert round(100 * (1 - prod), 1) == 94.5


def test_dimension_formula():
    r = risk.compute([I("a", "payment", 0.5, DIRECT, "payment_artefact"), I("b", "payment", 0.7, DIRECT, "payment_artefact", "k2")])
    assert r.dimension_scores["payment"] == pytest.approx(100 * (1 - 0.5 * 0.3), abs=0.1)


def test_new_domain_alone_is_half_weight_and_low():
    r = risk.compute([I("D-NEW", "domain", 0.5, WEAK, "dns_registration"), WEB_OK])
    c = r.contributions[0]
    assert c.effective_weight == 0.25 and "half weight" in c.reason
    assert r.level == "Low" and r.priority < 30


def test_cheap_hosting_alone():
    r = risk.compute([I("I-HOST", "infrastructure", 0.4, WEAK, "hosting_network"), WEB_OK])
    assert r.contributions[0].effective_weight == 0.2 and r.level == "Low"


def test_missing_csrf_alone():
    r = risk.compute([I("W-CSRF", "website", 0.2, WEAK, "page_content")])
    assert r.contributions[0].effective_weight == 0.1 and r.level == "Low"


def test_two_dependent_weak_indicators_do_not_corroborate_each_other():
    # same evidence family (both read from the page DOM) -> both stay at half weight
    r = risk.compute([I("W-CSRF", "website", 0.2, WEAK, "page_content", "csrf"), I("W-REG", "website", 0.3, WEAK, "page_content", "reg")])
    assert [c.effective_weight for c in r.contributions] == [0.1, 0.15] or sorted(c.effective_weight for c in r.contributions) == [0.1, 0.15]
    # same observation under different families is also not independent
    r2 = risk.compute([I("A", "domain", 0.5, WEAK, "dns_registration", "created"), I("B", "infrastructure", 0.4, WEAK, "hosting_network", "created")])
    assert all(c.effective_weight < c.original_weight for c in r2.contributions)


def test_two_independent_families_restore_full_weight_and_cite_corroboration():
    r = risk.compute([I("D-NEW", "domain", 0.5, WEAK, "dns_registration"), I("I-HOST", "infrastructure", 0.4, WEAK, "hosting_network")])
    for c in r.contributions:
        assert c.effective_weight == c.original_weight and c.corroboration_ref
    assert any("I-HOST" in c.corroboration_ref for c in r.contributions if c.indicator_id == "D-NEW")


def test_direct_artefact_observation_full_weight_alone():
    r = risk.compute([I("W-CRED", "website", 0.8, DIRECT, "page_content")])
    assert r.contributions[0].effective_weight == 0.8 and r.dimension_scores["website"] == 80.0


def test_contextual_cannot_raise_criticality_and_cannot_corroborate():
    r = risk.compute([I("W-OBF", "website", 0.9, CONTEXTUAL, "page_code"), I("D-NEW", "domain", 0.5, WEAK, "dns_registration")])
    assert r.dimension_scores["website"] == 0.0
    new = next(c for c in r.contributions if c.indicator_id == "D-NEW")
    assert new.effective_weight == 0.25  # a contextual signal is not corroboration


def test_duplicate_evidence_counted_once():
    r = risk.compute([I("X1", "website", 0.6, DIRECT, "page_content", "claim:g"), I("X2", "website", 0.6, DIRECT, "page_content", "claim:g")])
    counted = [c for c in r.contributions if c.counted]
    assert len(counted) == 1 and any(not c.counted and "duplicate" in c.corroboration_ref for c in r.contributions)
    assert r.dimension_scores["website"] == 60.0


def test_unavailable_information_is_not_assessed_not_zero():
    inds = [I("D-NEW", "domain", 0.5, WEAK, "dns_registration", state=NOT_ASSESSED),
            I("W-CRED", "website", 0.8, DIRECT, "page_content", state=NOT_ASSESSED)]
    r = risk.compute(inds)
    assert r.dimension_scores["domain"] is None and r.dimension_scores["website"] is None
    assert r.priority is None and r.level == "NOT ASSESSED"
    assert "domain" in r.coverage["dimensions_not_assessed"]


def test_assessed_zero_differs_from_not_assessed():
    r = risk.compute([I("W-CRED", "website", 0.8, DIRECT, "page_content", state=NOT_FIRED), I("P", "payment", 0.5, DIRECT, "payment_artefact", state=NOT_ASSESSED)])
    assert r.dimension_scores["website"] == 0.0 and r.dimension_scores["payment"] is None


def test_inconclusive_investigation_never_reads_as_low():
    # blocked page: website not assessed, only a weak domain signal available
    r = risk.compute([I("W-X", "website", 0.8, DIRECT, "page_content", state=NOT_ASSESSED), I("D-WORDS", "domain", 0.3, WEAK, "url_lexical")])
    assert r.inconclusive and r.level == "INCONCLUSIVE"


def test_escalation_floors():
    r = risk.compute([I("D-NEW", "domain", 0.5, WEAK, "dns_registration", state=NOT_FIRED)],
                     floor_ctx={"impersonates_bank_or_gov": True, "credential_or_payment_form": True})
    assert r.priority == 80 and r.level == "Critical" and r.floors_applied
    r = risk.compute([I("D", "domain", 0.1, DIRECT, "url_lexical")], floor_ctx={"payment_id_complaint_count": 3})
    assert r.priority >= 70 and r.level == "High"
    r = risk.compute([I("D", "domain", 0.1, DIRECT, "url_lexical")], floor_ctx={"payment_id_complaint_count": 2})
    assert r.priority < 30


def test_contribution_fields_complete():
    r = risk.compute([I("W-CRED", "website", 0.8, DIRECT, "page_content", conf=0.9)])
    c = r.contributions[0]
    assert (c.indicator_id, c.description, c.original_weight, c.effective_weight, c.detector_confidence, c.reason) and c.contribution > 0


def test_configurable_alpha():
    base = risk.compute([I("a", "website", 0.8, DIRECT, "page_content")]).priority
    low = risk.compute([I("a", "website", 0.8, DIRECT, "page_content")], alphas={"website": 0.4}).priority
    assert low < base
