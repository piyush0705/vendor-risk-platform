from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..extensions import db
from ..models import QuantAnalysis, Vendor, log_action
from ..services.quant import FIELDS, run_fair, suggest_inputs, validate_inputs
from .helpers import editor_required, parse_float

bp = Blueprint("quant", __name__, url_prefix="/quant")


@bp.route("/")
@login_required
def index():
    analyses = QuantAnalysis.query.order_by(QuantAnalysis.created_at.desc()).all()
    latest = {}
    for q in analyses:
        latest.setdefault(q.vendor_id, q)
    total = sum(q.results["summary"]["mean"] for q in latest.values())
    return render_template("quant/index.html", analyses=analyses, latest=list(latest.values()), total=total,
                           vendors=Vendor.query.order_by(Vendor.name).all())


@bp.route("/new/<int:vid>", methods=["GET", "POST"])
@editor_required
def new(vid):
    v = db.session.get(Vendor, vid) or abort(404)
    values = suggest_inputs(v)
    scenario = f"Compromise of {v.name} leading to breach or loss of our data / service"
    if request.method == "POST":
        scenario = request.form.get("scenario", "").strip() or scenario
        values = {name: parse_float(request.form.get(name), default) for name, _, default, _ in FIELDS}
        errors = validate_inputs(values)
        if errors:
            for e in errors:
                flash(e, "danger")
        else:
            results = run_fair(values, iterations=current_app.config["FAIR_ITERATIONS"])
            q = QuantAnalysis(vendor=v, scenario=scenario, inputs=values, results=results,
                              created_by=current_user.full_name)
            db.session.add(q)
            db.session.flush()
            log_action("run_fair", "QuantAnalysis", q.id, f"{v.name} ALE={results['summary']['mean']:.0f}")
            db.session.commit()
            return redirect(url_for("quant.view", qid=q.id))
    return render_template("quant/form.html", v=v, values=values, fields=FIELDS, scenario=scenario)


@bp.route("/<int:qid>")
@login_required
def view(qid):
    q = db.session.get(QuantAnalysis, qid) or abort(404)
    return render_template("quant/view.html", q=q, fields=FIELDS)


@bp.route("/<int:qid>/delete", methods=["POST"])
@editor_required
def delete(qid):
    q = db.session.get(QuantAnalysis, qid) or abort(404)
    vid = q.vendor_id
    db.session.delete(q)
    log_action("delete", "QuantAnalysis", qid)
    db.session.commit()
    flash("Analysis deleted.", "info")
    return redirect(url_for("vendors.detail", vid=vid, tab="quant"))
