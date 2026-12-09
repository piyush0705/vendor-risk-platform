import csv
import io
from datetime import date

from flask import Blueprint, Response, abort, current_app, render_template
from flask_login import login_required

from ..extensions import db
from ..models import MonitoringEvent, Risk, Vendor, log_action
from ..services.reporting import portfolio_report_pdf, register_xlsx, vendor_report_pdf

bp = Blueprint("reports", __name__, url_prefix="/reports")


def _file(data, name, mime):
    return Response(data, mimetype=mime, headers={"Content-Disposition": f"attachment; filename={name}"})


@bp.route("/")
@login_required
def index():
    return render_template("reports/index.html", vendors=Vendor.query.order_by(Vendor.name).all())


@bp.route("/vendor/<int:vid>.pdf")
@login_required
def vendor_pdf(vid):
    v = db.session.get(Vendor, vid) or abort(404)
    pdf = vendor_report_pdf(v, current_app.config["ORGANISATION_NAME"])
    log_action("export", "Report", v.id, "vendor pdf")
    db.session.commit()
    safe = "".join(ch for ch in v.name if ch.isalnum() or ch in "-_") or "vendor"
    return _file(pdf, f"vendor-risk-report-{safe}-{date.today()}.pdf", "application/pdf")


@bp.route("/portfolio.pdf")
@login_required
def portfolio_pdf():
    pdf = portfolio_report_pdf(Vendor.query.all(), Risk.query.all(),
                               MonitoringEvent.query.order_by(MonitoringEvent.detected_at.desc()).all(),
                               current_app.config["ORGANISATION_NAME"])
    log_action("export", "Report", None, "portfolio pdf")
    db.session.commit()
    return _file(pdf, f"tprm-portfolio-report-{date.today()}.pdf", "application/pdf")


@bp.route("/register.xlsx")
@login_required
def register_excel():
    data = register_xlsx(Vendor.query.order_by(Vendor.name).all(), Risk.query.order_by(Risk.id).all())
    log_action("export", "Report", None, "register xlsx")
    db.session.commit()
    return _file(data, f"risk-register-{date.today()}.xlsx",
                 "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@bp.route("/register.csv")
@login_required
def register_csv():
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Risk ID", "Vendor", "Title", "Category", "Likelihood", "Impact", "Score", "Level", "Residual score",
                "Treatment", "Status", "Owner", "Due date"])
    for r in Risk.query.order_by(Risk.id).all():
        w.writerow([f"R-{r.id}", r.vendor.name, r.title, r.category, r.likelihood, r.impact, r.score, r.level,
                    r.residual_score, r.treatment, r.status, r.owner, r.due_date])
    return _file(out.getvalue(), f"risk-register-{date.today()}.csv", "text/csv")
