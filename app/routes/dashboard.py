from datetime import date, timedelta

from flask import Blueprint, render_template
from flask_login import login_required

from ..models import MitigationAction, MonitoringEvent, Risk, Vendor
from ..services.scoring import risk_matrix

bp = Blueprint("dashboard", __name__)


@bp.route("/")
@login_required
def index():
    vendors = Vendor.query.filter(Vendor.status != "Offboarded").all()
    risks = Risk.query.all()
    open_risks = [r for r in risks if r.status != "Closed"]
    actions = MitigationAction.query.all()
    events = MonitoringEvent.query.order_by(MonitoringEvent.detected_at.desc()).limit(200).all()
    today = date.today()

    rated = [v for v in vendors if v.residual_risk is not None]
    kpis = {
        "vendors": len(vendors),
        "critical_high": sum(1 for v in vendors if v.risk_rating in ("Critical", "High")),
        "open_risks": len(open_risks),
        "critical_risks": sum(1 for r in open_risks if r.level == "Critical"),
        "avg_residual": round(sum(v.residual_risk for v in rated) / len(rated), 1) if rated else 0,
        "overdue_actions": sum(1 for a in actions if a.overdue),
        "reviews_due": sum(1 for v in vendors if v.next_review_date and v.next_review_date <= today + timedelta(days=30)),
        "alerts": sum(1 for e in events if not e.acknowledged),
        "unassessed": sum(1 for v in vendors if v.latest_assessment is None),
    }
    rating_counts = {k: sum(1 for v in vendors if v.risk_rating == k) for k in ("Critical", "High", "Medium", "Low")}
    rating_counts["Unrated"] = sum(1 for v in vendors if not v.risk_rating)
    tier_counts = {f"Tier {t}": sum(1 for v in vendors if v.tier == t) for t in (1, 2, 3, 4)}
    top = sorted(rated, key=lambda v: -v.residual_risk)[:10]

    cats = {}
    for r in open_risks:
        cats[r.category or "Other"] = cats.get(r.category or "Other", 0) + 1
    status_counts = {s: sum(1 for r in risks if r.status == s) for s in Risk.STATUSES}

    # domain weakness across portfolio (average of latest assessment domain scores)
    dom = {}
    for v in vendors:
        a = v.latest_assessment
        if a and a.domain_scores:
            for d, s in a.domain_scores.items():
                dom.setdefault(d, []).append(s)
    domain_avg = {d: round(sum(s) / len(s), 1) for d, s in dom.items()}

    upcoming = sorted([v for v in vendors if v.next_review_date], key=lambda v: v.next_review_date)[:8]
    return render_template("dashboard.html", kpis=kpis, rating_counts=rating_counts, tier_counts=tier_counts,
                           top=top, matrix=risk_matrix(open_risks), categories=cats, status_counts=status_counts,
                           domain_avg=domain_avg, events=[e for e in events if not e.acknowledged][:8],
                           upcoming=upcoming, vendors=vendors)
