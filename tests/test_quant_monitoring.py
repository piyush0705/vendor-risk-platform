from datetime import date, timedelta

import numpy as np

from app.extensions import db
from app.models import Certification, MonitoringEvent, Vendor
from app.services.monitoring import run_scan
from app.services.quant import FIELDS, pert, run_fair, validate_inputs


def defaults():
    return {n: d for n, _, d, _ in FIELDS}


def test_pert_within_bounds():
    s = pert(np.random.default_rng(1), 10, 20, 50, 10000)
    assert s.min() >= 10 and s.max() <= 50
    assert 18 < s.mean() < 27  # PERT mean = (10 + 4*20 + 50)/6 = 23.3


def test_fair_simulation_properties():
    r = run_fair(defaults(), iterations=5000, seed=7)
    s = r["summary"]
    assert s["p10"] <= s["p50"] <= s["p90"] <= s["p95"] <= s["p99"]
    assert 0 < s["prob_any_loss"] <= 1
    wc = r["with_control"]
    assert wc["summary"]["mean"] < s["mean"]
    assert wc["risk_reduction"] > 0
    probs = [p["p"] for p in r["exceedance"]]
    assert probs == sorted(probs, reverse=True)


def test_fair_reproducible_with_seed():
    assert run_fair(defaults(), 2000, seed=3)["summary"] == run_fair(defaults(), 2000, seed=3)["summary"]


def test_fair_validation():
    p = defaults()
    p["pl_min"], p["pl_max"] = 100, 10
    p["vuln_ml"] = 150
    errs = validate_inputs(p)
    assert any("Primary loss" in e for e in errs) and any("vuln" in e for e in errs)


def test_monitoring_detects_expired_cert_and_dedupes(app):
    v = Vendor.query.filter_by(name="BrightDesk Support").first()
    db.session.add(Certification(vendor=v, name="Test Cert", expires_on=date.today() - timedelta(days=1)))
    db.session.flush()
    run_scan([v])
    n1 = MonitoringEvent.query.filter_by(vendor_id=v.id, event_type="Certification Expiry").count()
    run_scan([v])
    n2 = MonitoringEvent.query.filter_by(vendor_id=v.id, event_type="Certification Expiry").count()
    assert n1 >= 1 and n1 == n2


def test_unacknowledged_alerts_raise_residual(app):
    v = Vendor.query.filter_by(name="BrightDesk Support").first()
    from app.services.scoring import recalculate_vendor
    recalculate_vendor(v)
    before = v.residual_risk
    db.session.add(MonitoringEvent(vendor=v, event_type="Data Breach Report", severity="Critical", title="x", fingerprint="t"))
    db.session.flush()
    db.session.refresh(v)
    recalculate_vendor(v)
    assert v.residual_risk > before
