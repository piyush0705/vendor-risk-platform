from datetime import date, datetime, timedelta

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..extensions import db
from ..models import utcnow
from ..models import MitigationAction, Risk, Vendor, log_action
from ..services.control_library import DOMAIN_RISK_CATEGORY
from ..services.scoring import TREATMENT_SLA_DAYS, matrix_level, recalculate_vendor, risk_matrix
from .helpers import editor_required, parse_date, parse_float, parse_int

bp = Blueprint("risks", __name__, url_prefix="/risks")
CATEGORIES = sorted(set(DOMAIN_RISK_CATEGORY.values()) | {"Financial", "Geopolitical", "Concentration", "Other"})


def get_risk(rid):
    r = db.session.get(Risk, rid)
    if r is None:
        abort(404)
    return r


@bp.route("/")
@login_required
def index():
    q = Risk.query.join(Vendor)
    a = request.args
    if a.get("vendor"):
        q = q.filter(Risk.vendor_id == parse_int(a["vendor"]))
    if a.get("status"):
        q = q.filter(Risk.status == a["status"])
    elif not a.get("all"):
        q = q.filter(Risk.status != "Closed")
    if a.get("category"):
        q = q.filter(Risk.category == a["category"])
    if a.get("q"):
        q = q.filter(Risk.title.ilike(f"%{a['q']}%"))
    risks = q.all()
    if a.get("level"):
        risks = [r for r in risks if r.level == a["level"]]
    if a.get("l") and a.get("i"):
        risks = [r for r in risks if r.likelihood == parse_int(a["l"]) and r.impact == parse_int(a["i"])]
    if a.get("overdue"):
        risks = [r for r in risks if r.overdue]
    risks.sort(key=lambda r: (-r.score, r.due_date or date.max))
    return render_template("risks/index.html", risks=risks, matrix=risk_matrix(risks),
                           residual_matrix=risk_matrix(risks, residual=True),
                           vendors=Vendor.query.order_by(Vendor.name).all(), statuses=Risk.STATUSES,
                           categories=CATEGORIES)


def _fill(r, f):
    r.title = f.get("title", "").strip()
    r.description = f.get("description", "").strip()
    r.category = f.get("category")
    r.likelihood = parse_int(f.get("likelihood"), 3, 1, 5)
    r.impact = parse_int(f.get("impact"), 3, 1, 5)
    r.residual_likelihood = parse_int(f.get("residual_likelihood"), 0, 0, 5) or None
    r.residual_impact = parse_int(f.get("residual_impact"), 0, 0, 5) or None
    r.treatment = f.get("treatment") if f.get("treatment") in Risk.TREATMENTS else "Mitigate"
    new_status = f.get("status") if f.get("status") in Risk.STATUSES else "Open"
    if new_status == "Closed" and r.status != "Closed":
        r.closed_at = utcnow()
    r.status = new_status
    r.owner = f.get("owner", "").strip()
    r.due_date = parse_date(f.get("due_date"))
    r.acceptance_justification = f.get("acceptance_justification", "").strip()


def _validate(r):
    if not r.title:
        return "Title is required."
    if (r.treatment == "Accept" or r.status == "Accepted") and not r.acceptance_justification:
        return "Risk acceptance requires a documented justification (and should be approved by the risk owner)."
    return None


@bp.route("/new", methods=["GET", "POST"])
@editor_required
def new():
    r = Risk(vendor_id=parse_int(request.args.get("vendor")) or None, likelihood=3, impact=3, status="Open")
    if request.method == "POST":
        _fill(r, request.form)
        r.vendor_id = parse_int(request.form.get("vendor_id"))
        r.source = "Manual"
        vendor = db.session.get(Vendor, r.vendor_id)
        err = _validate(r) or (None if vendor else "Select a vendor.")
        if err:
            flash(err, "danger")
        else:
            if not r.due_date:
                r.due_date = date.today() + timedelta(days=TREATMENT_SLA_DAYS[matrix_level(r.score)])
            db.session.add(r)
            db.session.flush()
            recalculate_vendor(vendor)
            log_action("create", "Risk", r.id, r.title)
            db.session.commit()
            flash("Risk added to the register.", "success")
            return redirect(url_for("risks.detail", rid=r.id))
    return render_template("risks/form.html", r=r, vendors=Vendor.query.order_by(Vendor.name).all(),
                           categories=CATEGORIES, R=Risk)


@bp.route("/<int:rid>")
@login_required
def detail(rid):
    r = get_risk(rid)
    from ..services.scoring import control_for
    return render_template("risks/detail.html", r=r, control=control_for(r.control_id), A=MitigationAction)


@bp.route("/<int:rid>/edit", methods=["GET", "POST"])
@editor_required
def edit(rid):
    r = get_risk(rid)
    if request.method == "POST":
        before = f"{r.status}/{r.treatment}/{r.likelihood}x{r.impact}"
        _fill(r, request.form)
        err = _validate(r)
        if err:
            flash(err, "danger")
            db.session.rollback()
            r = get_risk(rid)
        else:
            log_action("update", "Risk", r.id, f"{before} -> {r.status}/{r.treatment}/{r.likelihood}x{r.impact}")
            recalculate_vendor(r.vendor)
            db.session.commit()
            flash("Risk updated.", "success")
            return redirect(url_for("risks.detail", rid=r.id))
    return render_template("risks/form.html", r=r, vendors=Vendor.query.order_by(Vendor.name).all(),
                           categories=CATEGORIES, R=Risk)


@bp.route("/<int:rid>/delete", methods=["POST"])
@editor_required
def delete(rid):
    r = get_risk(rid)
    vendor = r.vendor
    log_action("delete", "Risk", r.id, r.title)
    db.session.delete(r)
    db.session.flush()
    recalculate_vendor(vendor)
    db.session.commit()
    flash("Risk deleted.", "info")
    return redirect(url_for("risks.index"))


@bp.route("/<int:rid>/actions", methods=["POST"])
@editor_required
def add_action(rid):
    r = get_risk(rid)
    title = request.form.get("title", "").strip()
    if not title:
        flash("Action title is required.", "danger")
    else:
        a = MitigationAction(risk=r, title=title, description=request.form.get("description", "").strip(),
                             owner=request.form.get("owner", "").strip(),
                             due_date=parse_date(request.form.get("due_date")),
                             cost_estimate=parse_float(request.form.get("cost_estimate")))
        db.session.add(a)
        if r.status == "Open":
            r.status = "In Treatment"
        log_action("add_action", "Risk", r.id, title)
        db.session.commit()
        flash("Mitigation action added.", "success")
    return redirect(url_for("risks.detail", rid=r.id))


@bp.route("/actions/<int:act_id>/status", methods=["POST"])
@editor_required
def action_status(act_id):
    a = db.session.get(MitigationAction, act_id) or abort(404)
    status = request.form.get("status")
    if status in MitigationAction.STATUSES:
        a.status = status
        a.completed_at = utcnow() if status == "Completed" else None
        r = a.risk
        if status in ("In Progress", "Completed") and r.status == "Open":
            r.status = "In Treatment"
        log_action("action_status", "MitigationAction", a.id, status)
        if r.actions and all(x.status == "Completed" for x in r.actions) and r.status == "In Treatment":
            flash("All actions complete. Update the residual likelihood/impact and close the risk once verified.", "info")
        db.session.commit()
    return redirect(request.referrer or url_for("risks.detail", rid=a.risk_id))


@bp.route("/actions/<int:act_id>/delete", methods=["POST"])
@editor_required
def delete_action(act_id):
    a = db.session.get(MitigationAction, act_id) or abort(404)
    rid = a.risk_id
    db.session.delete(a)
    log_action("delete_action", "MitigationAction", act_id, a.title)
    db.session.commit()
    return redirect(url_for("risks.detail", rid=rid))


@bp.route("/actions")
@login_required
def actions():
    q = MitigationAction.query.join(Risk)
    status = request.args.get("status")
    acts = q.all()
    if status == "open":
        acts = [a for a in acts if a.status != "Completed"]
    elif status == "overdue":
        acts = [a for a in acts if a.overdue]
    elif status in MitigationAction.STATUSES:
        acts = [a for a in acts if a.status == status]
    acts.sort(key=lambda a: (a.status == "Completed", a.due_date or date.max))
    return render_template("risks/actions.html", actions=acts, A=MitigationAction)
