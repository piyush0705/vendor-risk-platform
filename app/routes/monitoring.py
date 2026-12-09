from datetime import datetime

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..extensions import db
from ..models import utcnow
from ..models import Certification, MonitoringEvent, Risk, Vendor, log_action
from ..services.monitoring import run_scan
from ..services.scoring import recalculate_vendor
from .helpers import editor_required, parse_int

bp = Blueprint("monitoring", __name__, url_prefix="/monitoring")


@bp.route("/")
@login_required
def index():
    q = MonitoringEvent.query
    a = request.args
    if a.get("vendor"):
        q = q.filter_by(vendor_id=parse_int(a["vendor"]))
    if a.get("severity"):
        q = q.filter_by(severity=a["severity"])
    if a.get("type"):
        q = q.filter_by(event_type=a["type"])
    if not a.get("all"):
        q = q.filter_by(acknowledged=False)
    events = q.order_by(MonitoringEvent.detected_at.desc()).limit(500).all()
    vendors = Vendor.query.filter(Vendor.status != "Offboarded").order_by(Vendor.name).all()
    certs = sorted([c for c in Certification.query.all() if c.state in ("Expired", "Expiring")],
                   key=lambda c: c.expires_on)
    return render_template("monitoring/index.html", events=events, vendors=vendors, certs=certs,
                           severities=MonitoringEvent.SEVERITIES, types=MonitoringEvent.TYPES)


@bp.route("/scan", methods=["POST"])
@editor_required
def scan():
    vid = parse_int(request.form.get("vendor_id"))
    vendors = [db.session.get(Vendor, vid)] if vid else Vendor.query.all()
    vendors = [v for v in vendors if v]
    events = run_scan(vendors)
    db.session.commit()
    flash(f"Monitoring scan completed for {len(vendors)} vendor(s): {len(events)} new alert(s).",
          "warning" if events else "success")
    return redirect(request.referrer or url_for("monitoring.index"))


@bp.route("/events/<int:eid>/ack", methods=["POST"])
@editor_required
def acknowledge(eid):
    e = db.session.get(MonitoringEvent, eid) or abort(404)
    e.acknowledged = True
    e.acknowledged_by = current_user.full_name
    e.acknowledged_at = utcnow()
    e.resolution_note = request.form.get("note", "").strip()
    if request.form.get("raise_risk"):
        sev_map = {"Critical": (4, 5), "High": (4, 4), "Medium": (3, 3), "Low": (2, 2), "Info": (1, 2)}
        l, i = sev_map.get(e.severity, (3, 3))
        r = Risk(vendor=e.vendor, title=e.title[:200], description=f"Raised from monitoring alert: {e.description}",
                 category="Cyber Attack" if e.event_type in ("Vulnerability Disclosure", "Dark Web Exposure") else "Supply Chain",
                 likelihood=l, impact=i, source="Monitoring", owner=e.vendor.business_owner, status="Open")
        db.session.add(r)
        flash("Risk raised in the register from this alert.", "info")
    recalculate_vendor(e.vendor)
    log_action("acknowledge", "MonitoringEvent", e.id, e.resolution_note)
    db.session.commit()
    return redirect(request.referrer or url_for("monitoring.index"))
