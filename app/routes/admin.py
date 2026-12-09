from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user

from ..extensions import db
from ..models import AuditLog, User, log_action
from .helpers import admin_required, parse_int

bp = Blueprint("admin", __name__, url_prefix="/admin")


@bp.route("/users", methods=["GET", "POST"])
@admin_required
def users():
    if request.method == "POST":
        f = request.form
        username = f.get("username", "").strip()
        if not username or len(f.get("password", "")) < 8:
            flash("Username and a password of at least 8 characters are required.", "danger")
        elif User.query.filter_by(username=username).first():
            flash("Username already exists.", "danger")
        else:
            u = User(username=username, full_name=f.get("full_name", "").strip() or username,
                     email=f.get("email", "").strip(), role=f.get("role") if f.get("role") in User.ROLES else "viewer")
            u.set_password(f["password"])
            db.session.add(u)
            db.session.flush()
            log_action("create", "User", u.id, f"{username} ({u.role})")
            db.session.commit()
            flash("User created.", "success")
        return redirect(url_for("admin.users"))
    return render_template("admin/users.html", users=User.query.order_by(User.username).all(), roles=User.ROLES)


@bp.route("/users/<int:uid>", methods=["POST"])
@admin_required
def update_user(uid):
    u = db.session.get(User, uid) or abort(404)
    if u.id == current_user.id and (request.form.get("role") != "admin" or not request.form.get("active")):
        flash("You cannot demote or deactivate your own account.", "warning")
        return redirect(url_for("admin.users"))
    if request.form.get("role") in User.ROLES:
        u.role = request.form["role"]
    u.active = bool(request.form.get("active"))
    if request.form.get("password"):
        if len(request.form["password"]) < 8:
            flash("Password must be at least 8 characters.", "danger")
            return redirect(url_for("admin.users"))
        u.set_password(request.form["password"])
    log_action("update", "User", u.id, f"role={u.role} active={u.active}")
    db.session.commit()
    flash(f"User {u.username} updated.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@admin_required
def audit():
    page = parse_int(request.args.get("page"), 1, 1)
    q = AuditLog.query.order_by(AuditLog.timestamp.desc())
    if request.args.get("user"):
        q = q.filter_by(username=request.args["user"])
    if request.args.get("entity"):
        q = q.filter_by(entity=request.args["entity"])
    p = q.paginate(page=page, per_page=50, error_out=False)
    return render_template("admin/audit.html", p=p)
