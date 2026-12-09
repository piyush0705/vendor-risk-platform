from datetime import date, datetime, timedelta

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from ..extensions import db
from ..models import utcnow
from ..models import Assessment, AssessmentResponse, Vendor, log_action
from ..services.control_library import ANSWER_CHOICES, CONTROLS, controls_by_domain
from ..services.scoring import assessment_gaps, generate_risks_from_assessment, recalculate_vendor, score_assessment
from .helpers import editor_required, parse_date

bp = Blueprint("assessments", __name__)


def get_assessment(aid):
    a = db.session.get(Assessment, aid)
    if a is None:
        abort(404)
    return a


def save_responses(a, form):
    rmap = a.response_map()
    for c in CONTROLS:
        ans = form.get(f"answer_{c['id']}")
        comment = form.get(f"comment_{c['id']}", "").strip()
        evidence = form.get(f"evidence_{c['id']}", "").strip()
        if ans not in ("yes", "partial", "no", "na"):
            ans = None
        r = rmap.get(c["id"])
        if r is None:
            if not (ans or comment or evidence):
                continue
            r = AssessmentResponse(assessment=a, control_id=c["id"])
            db.session.add(r)
        r.answer, r.comment, r.evidence = ans, comment, evidence
    db.session.flush()
    score_assessment(a)


def finalise(a, submitted_by):
    unanswered = [c["id"] for c in CONTROLS if not (a.response_map().get(c["id"]) and a.response_map()[c["id"]].answer)]
    if unanswered:
        return unanswered
    a.status = "Submitted"
    a.submitted_at = utcnow()
    a.submitted_by = submitted_by
    score_assessment(a)
    db.session.flush()
    generate_risks_from_assessment(a)
    recalculate_vendor(a.vendor)
    return []


@bp.route("/assessments/")
@login_required
def index():
    status = request.args.get("status")
    q = Assessment.query
    if status:
        q = q.filter_by(status=status)
    return render_template("assessments/index.html", assessments=q.order_by(Assessment.created_at.desc()).all(),
                           statuses=Assessment.STATUSES)


@bp.route("/vendors/<int:vid>/assessments/new", methods=["POST"])
@editor_required
def new(vid):
    v = db.session.get(Vendor, vid) or abort(404)
    title = request.form.get("title", "").strip() or f"{date.today().year} Security Assessment"
    a = Assessment(vendor=v, title=title, assessor=current_user,
                   due_date=parse_date(request.form.get("due_date")) or date.today() + timedelta(days=30))
    db.session.add(a)
    db.session.flush()
    log_action("create", "Assessment", a.id, f"{v.name}: {title}")
    db.session.commit()
    flash("Assessment created. Complete it internally or send the secure link to the vendor.", "success")
    return redirect(url_for("assessments.view", aid=a.id))


@bp.route("/assessments/<int:aid>")
@login_required
def view(aid):
    a = get_assessment(aid)
    portal_url = url_for("assessments.portal", token=a.access_token, _external=True)
    return render_template("assessments/view.html", a=a, gaps=assessment_gaps(a) if a.responses else [],
                           grouped=controls_by_domain(), rmap=a.response_map(), portal_url=portal_url)


@bp.route("/assessments/<int:aid>/fill", methods=["GET", "POST"])
@editor_required
def fill(aid):
    a = get_assessment(aid)
    if request.method == "POST":
        save_responses(a, request.form)
        if request.form.get("action") == "submit":
            missing = finalise(a, current_user.full_name)
            if missing:
                db.session.commit()
                flash(f"{len(missing)} controls are unanswered (e.g. {', '.join(missing[:5])}). Draft saved.", "warning")
                return redirect(url_for("assessments.fill", aid=a.id))
            log_action("submit", "Assessment", a.id, f"CE={a.control_effectiveness}")
            db.session.commit()
            flash(f"Assessment submitted. Control effectiveness {a.control_effectiveness:.0f}%. "
                  f"Risks generated in the register for every control gap.", "success")
            return redirect(url_for("assessments.view", aid=a.id))
        db.session.commit()
        flash("Draft saved.", "info")
        return redirect(url_for("assessments.fill", aid=a.id))
    return render_template("assessments/fill.html", a=a, grouped=controls_by_domain(), rmap=a.response_map(),
                           choices=ANSWER_CHOICES, portal=False)


@bp.route("/assessments/<int:aid>/send", methods=["POST"])
@editor_required
def send(aid):
    a = get_assessment(aid)
    if a.status == "Draft":
        a.status = "Sent to Vendor"
        log_action("send", "Assessment", a.id, a.vendor.contact_email)
        db.session.commit()
    flash(f"Questionnaire marked as sent. Share the secure portal link with {a.vendor.contact_name or 'the vendor'}"
          f" ({a.vendor.contact_email or 'no email on file'}).", "success")
    return redirect(url_for("assessments.view", aid=a.id))


@bp.route("/portal/<token>", methods=["GET", "POST"])
def portal(token):
    """Vendor self-service questionnaire - no account required, secured by an unguessable token."""
    a = Assessment.query.filter_by(access_token=token).first_or_404()
    if a.status in ("Submitted", "Reviewed"):
        return render_template("assessments/portal_done.html", a=a)
    if request.method == "POST":
        save_responses(a, request.form)
        if request.form.get("action") == "submit":
            name = request.form.get("respondent", "").strip() or "Vendor"
            missing = finalise(a, f"{name} (vendor portal)")
            if missing:
                db.session.commit()
                flash(f"Please answer all questions before submitting ({len(missing)} remaining). Your progress was saved.", "warning")
                return redirect(url_for("assessments.portal", token=token))
            log_action("portal_submit", "Assessment", a.id, name, username="vendor-portal")
            db.session.commit()
            return render_template("assessments/portal_done.html", a=a)
        db.session.commit()
        flash("Progress saved. You can return to this link at any time.", "info")
        return redirect(url_for("assessments.portal", token=token))
    return render_template("assessments/fill.html", a=a, grouped=controls_by_domain(), rmap=a.response_map(),
                           choices=ANSWER_CHOICES, portal=True)


@bp.route("/assessments/<int:aid>/review", methods=["POST"])
@editor_required
def review(aid):
    a = get_assessment(aid)
    if a.status not in ("Submitted", "Reviewed"):
        flash("Only submitted assessments can be reviewed.", "warning")
        return redirect(url_for("assessments.view", aid=a.id))
    for r in a.responses:
        r.verified = bool(request.form.get(f"verified_{r.control_id}"))
        override = request.form.get(f"override_{r.control_id}")
        if override in ("yes", "partial", "no", "na") and override != r.answer:
            r.comment = (r.comment or "") + f"\n[Analyst override: {r.answer} -> {override} by {current_user.full_name}]"
            r.answer = override
    a.reviewer_notes = request.form.get("reviewer_notes", "").strip()
    a.status = "Reviewed"
    a.reviewed_at = utcnow()
    score_assessment(a)
    db.session.flush()
    generate_risks_from_assessment(a)
    recalculate_vendor(a.vendor)
    log_action("review", "Assessment", a.id, f"CE={a.control_effectiveness}")
    db.session.commit()
    flash("Review completed. Scores, risk register and vendor rating updated.", "success")
    return redirect(url_for("assessments.view", aid=a.id))


@bp.route("/assessments/<int:aid>/delete", methods=["POST"])
@editor_required
def delete(aid):
    a = get_assessment(aid)
    v = a.vendor
    log_action("delete", "Assessment", a.id, a.title)
    db.session.delete(a)
    db.session.flush()
    db.session.refresh(v)
    recalculate_vendor(v)
    db.session.commit()
    flash("Assessment deleted.", "info")
    return redirect(url_for("vendors.detail", vid=v.id, tab="assessments"))
