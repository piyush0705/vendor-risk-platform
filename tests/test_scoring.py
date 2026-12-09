from app.models import Assessment, AssessmentResponse, BusinessImpact, Vendor
from app.services.control_library import CONTROLS, FRAMEWORKS
from app.services.scoring import (compute_inherent_risk, generate_risks_from_assessment, matrix_level, rating_for,
                                  recalculate_vendor, score_assessment, tier_for)
from app.extensions import db


def make_bia(**kw):
    base = dict(data_types=[], data_volume=0, access_level=0, confidentiality_impact=1, integrity_impact=1,
                availability_impact=1, financial_impact=1, operational_impact=1, regulatory_impact=1,
                reputational_impact=1, supports_critical_function=False, substitutability=1, rto_hours=720)
    base.update(kw)
    return BusinessImpact(**base)


def test_inherent_risk_bounds_and_monotonic():
    low, _ = compute_inherent_risk(make_bia())
    high, parts = compute_inherent_risk(make_bia(
        data_types=["special", "financial", "pii", "credentials"], data_volume=5, access_level=4,
        confidentiality_impact=5, integrity_impact=5, availability_impact=5, financial_impact=5, operational_impact=5,
        regulatory_impact=5, reputational_impact=5, supports_critical_function=True, substitutability=5, rto_hours=1))
    assert 0 <= low < 10
    assert high == 100
    assert set(parts) == {"Data exposure", "Access to environment", "Business impact", "Service criticality"}


def test_tiering_and_rating_bands():
    assert tier_for(80, None) == 1 and tier_for(50, None) == 2 and tier_for(30, None) == 3 and tier_for(10, None) == 4
    assert tier_for(10, make_bia(supports_critical_function=True)) == 2
    assert rating_for(75) == "Critical" and rating_for(55) == "High" and rating_for(35) == "Medium" and rating_for(5) == "Low"
    assert matrix_level(25) == "Critical" and matrix_level(12) == "High" and matrix_level(6) == "Medium" and matrix_level(2) == "Low"


def _vendor_with_answers(answer, evidence="doc"):
    v = Vendor(name=f"Test-{answer}-{evidence}")
    db.session.add(v)
    v.bia = make_bia(data_types=["pii"], data_volume=3, access_level=2, confidentiality_impact=4)
    a = Assessment(vendor=v, title="t", status="Submitted")
    db.session.add(a)
    for c in CONTROLS:
        db.session.add(AssessmentResponse(assessment=a, control_id=c["id"], answer=answer, evidence=evidence))
    db.session.flush()
    return v, a


def test_assessment_scoring(app):
    _, a = _vendor_with_answers("yes")
    assert score_assessment(a) == 100
    assert set(a.framework_scores) == set(FRAMEWORKS)
    _, a = _vendor_with_answers("partial")
    assert score_assessment(a) == 50
    _, a = _vendor_with_answers("yes", evidence="")
    assert score_assessment(a) == 85  # assurance discount for un-evidenced "yes"


def test_residual_risk_reduced_by_controls(app):
    good, a1 = _vendor_with_answers("yes")
    bad, a2 = _vendor_with_answers("no")
    for v, a in ((good, a1), (bad, a2)):
        score_assessment(a)
        recalculate_vendor(v)
    assert good.inherent_risk == bad.inherent_risk
    assert bad.residual_risk == bad.inherent_risk           # no control credit
    assert abs(good.residual_risk - good.inherent_risk * 0.15) < 0.2


def test_risk_generation_and_auto_close(app):
    v, a = _vendor_with_answers("no")
    score_assessment(a)
    created, _, _ = generate_risks_from_assessment(a)
    assert created == len(CONTROLS)
    assert all(r.actions for r in v.risks)
    # follow-up assessment where every control is now implemented closes assessment-sourced risks
    a2 = Assessment(vendor=v, title="t2", status="Submitted")
    db.session.add(a2)
    for c in CONTROLS:
        db.session.add(AssessmentResponse(assessment=a2, control_id=c["id"], answer="yes", evidence="x"))
    db.session.flush()
    _, _, closed = generate_risks_from_assessment(a2)
    assert closed == len(CONTROLS)
    assert all(r.status == "Closed" for r in v.risks)


def test_seed_portfolio_is_consistent(app):
    vendors = Vendor.query.all()
    assert len(vendors) == 12
    for v in vendors:
        assert v.tier in (1, 2, 3, 4)
        assert 0 <= v.residual_risk <= 100
        if v.latest_assessment:
            assert v.control_effectiveness == v.latest_assessment.control_effectiveness
