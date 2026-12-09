from flask import Blueprint, render_template, request
from flask_login import login_required

from ..models import Vendor
from ..services.control_library import CONTROLS, FRAMEWORKS, controls_by_domain, framework_coverage

bp = Blueprint("frameworks", __name__, url_prefix="/frameworks")


@bp.route("/")
@login_required
def index():
    fw = request.args.get("fw")
    vendors = [v for v in Vendor.query.order_by(Vendor.name).all() if v.latest_assessment]
    return render_template("frameworks/index.html", grouped=controls_by_domain(), coverage=framework_coverage(),
                           selected=fw if fw in FRAMEWORKS else None, vendors=vendors, n_controls=len(CONTROLS))
