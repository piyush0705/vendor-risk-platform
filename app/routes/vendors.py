from datetime import date

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import login_required

from ..extensions import db
from ..models import BusinessImpact, Certification, Vendor, log_action
from ..services.scoring import compute_inherent_risk, recalculate_vendor, risk_matrix
from .helpers import editor_required, parse_date, parse_float, parse_int

bp = Blueprint("vendors", __name__, url_prefix="/vendors")


def get_vendor(vid):
    v = db.session.get(Vendor, vid)
    if v is None:
        abort(404)
    return v


@bp.route("/")
@login_required
def index():
    q = Vendor.query
    search = request.args.get("q", "").strip()
    if search:
        q = q.filter(Vendor.name.ilike(f"%{search}%") | Vendor.service_type.ilike(f"%{search}%"))
    if request.args.get("rating"):
        q = q.filter(Vendor.risk_rating == request.args["rating"])
    if request.args.get("tier"):
        q = q.filter(Vendor.tier == parse_int(request.args["tier"]))
    if request.args.get("status"):
        q = q.filter(Vendor.status == request.args["status"])
    sort = request.args.get("sort", "residual")
    order = {"name": Vendor.name.asc(), "residual": Vendor.residual_risk.desc().nullslast(),
             "tier": Vendor.tier.asc().nullslast(), "review": Vendor.next_review_date.asc().nullslast()}
    vendors = q.order_by(order.get(sort, order["residual"])).all()
    return render_template("vendors/index.html", vendors=vendors, statuses=Vendor.STATUSES)


def _fill_vendor(v, f):
    v.name = f.get("name", "").strip()
    v.legal_name = f.get("legal_name", "").strip()
    v.service_type = f.get("service_type")
    v.service_description = f.get("service_description", "").strip()
    v.country = f.get("country", "").strip()
    v.website = f.get("website", "").strip()
    v.domain = f.get("domain", "").strip()
    v.contact_name = f.get("contact_name", "").strip()
    v.contact_email = f.get("contact_email", "").strip()
    v.business_owner = f.get("business_owner", "").strip()
    v.status = f.get("status") if f.get("status") in Vendor.STATUSES else "Onboarding"
    v.contract_start = parse_date(f.get("contract_start"))
    v.contract_end = parse_date(f.get("contract_end"))
    v.annual_spend = parse_float(f.get("annual_spend"))


@bp.route("/new", methods=["GET", "POST"])
@editor_required
def new():
    v = Vendor()
    if request.method == "POST":
        _fill_vendor(v, request.form)
        if not v.name:
            flash("Vendor name is required.", "danger")
        elif Vendor.query.filter_by(name=v.name).first():
            flash("A vendor with this name already exists.", "danger")
        else:
            db.session.add(v)
            db.session.flush()
            recalculate_vendor(v)
            log_action("create", "Vendor", v.id, v.name)
            db.session.commit()
            flash("Vendor created. Next step: complete the Business Impact Assessment to determine its tier.", "success")
            return redirect(url_for("vendors.bia", vid=v.id))
    return render_template("vendors/form.html", v=v, statuses=Vendor.STATUSES, types=Vendor.SERVICE_TYPES)


@bp.route("/<int:vid>/edit", methods=["GET", "POST"])
@editor_required
def edit(vid):
    v = get_vendor(vid)
    if request.method == "POST":
        old_name = v.name
        _fill_vendor(v, request.form)
        clash = Vendor.query.filter(Vendor.name == v.name, Vendor.id != v.id).first()
        if not v.name or clash:
            flash("Vendor name is required and must be unique.", "danger")
            v.name = old_name
        else:
            recalculate_vendor(v)
            log_action("update", "Vendor", v.id, v.name)
            db.session.commit()
            flash("Vendor updated.", "success")
            return redirect(url_for("vendors.detail", vid=v.id))
    return render_template("vendors/form.html", v=v, statuses=Vendor.STATUSES, types=Vendor.SERVICE_TYPES)


@bp.route("/<int:vid>/delete", methods=["POST"])
@editor_required
def delete(vid):
    v = get_vendor(vid)
    log_action("delete", "Vendor", v.id, v.name)
    db.session.delete(v)
    db.session.commit()
    flash(f"Vendor {v.name} deleted.", "info")
    return redirect(url_for("vendors.index"))


@bp.route("/<int:vid>")
@login_required
def detail(vid):
    v = get_vendor(vid)
    inherent, parts = compute_inherent_risk(v.bia)
    return render_template("vendors/detail.html", v=v, parts=parts, matrix=risk_matrix(v.open_risks),
                           tab=request.args.get("tab", "overview"))


@bp.route("/<int:vid>/bia", methods=["GET", "POST"])
@editor_required
def bia(vid):
    v = get_vendor(vid)
    b = v.bia or BusinessImpact(vendor=v, data_types=[])
    if request.method == "POST":
        f = request.form
        valid = {k for k, _, _ in BusinessImpact.DATA_TYPES}
        b.data_types = [t for t in f.getlist("data_types") if t in valid]
        b.data_volume = parse_int(f.get("data_volume"), 0, 0, 5)
        b.access_level = parse_int(f.get("access_level"), 0, 0, 4)
        for fld in ("confidentiality_impact", "integrity_impact", "availability_impact", "financial_impact",
                    "operational_impact", "regulatory_impact", "reputational_impact", "substitutability"):
            setattr(b, fld, parse_int(f.get(fld), 3, 1, 5))
        b.supports_critical_function = bool(f.get("supports_critical_function"))
        b.rto_hours = parse_int(f.get("rto_hours"), 72, 0)
        b.estimated_outage_cost_per_day = parse_float(f.get("estimated_outage_cost_per_day"))
        b.notes = f.get("notes", "").strip()
        db.session.add(b)
        recalculate_vendor(v)
        log_action("update_bia", "Vendor", v.id, f"inherent={v.inherent_risk} tier={v.tier}")
        db.session.commit()
        flash(f"Business impact assessment saved. Inherent risk {v.inherent_risk:.0f}/100 - Tier {v.tier}.", "success")
        return redirect(url_for("vendors.detail", vid=v.id))
    return render_template("vendors/bia.html", v=v, b=b, BIA=BusinessImpact)


@bp.route("/<int:vid>/certifications", methods=["POST"])
@editor_required
def add_certification(vid):
    v = get_vendor(vid)
    name = request.form.get("name", "").strip()
    if not name:
        flash("Certification name is required.", "danger")
    else:
        c = Certification(vendor=v, name=name, issuer=request.form.get("issuer", "").strip(),
                          issued_on=parse_date(request.form.get("issued_on")),
                          expires_on=parse_date(request.form.get("expires_on")),
                          scope=request.form.get("scope", "").strip())
        db.session.add(c)
        log_action("add_certification", "Vendor", v.id, name)
        db.session.commit()
        flash("Certification added.", "success")
    return redirect(url_for("vendors.detail", vid=v.id, tab="monitoring"))


@bp.route("/certifications/<int:cid>/delete", methods=["POST"])
@editor_required
def delete_certification(cid):
    c = db.session.get(Certification, cid) or abort(404)
    vid = c.vendor_id
    db.session.delete(c)
    log_action("delete_certification", "Vendor", vid, c.name)
    db.session.commit()
    return redirect(url_for("vendors.detail", vid=vid, tab="monitoring"))


@bp.route("/<int:vid>/recalculate", methods=["POST"])
@editor_required
def recalculate(vid):
    v = get_vendor(vid)
    recalculate_vendor(v)
    db.session.commit()
    flash("Risk scores recalculated.", "info")
    return redirect(url_for("vendors.detail", vid=v.id))
