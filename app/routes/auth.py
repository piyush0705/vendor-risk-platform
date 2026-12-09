from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from ..extensions import db
from ..models import User, log_action

bp = Blueprint("auth", __name__)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))
    if request.method == "POST":
        user = User.query.filter_by(username=request.form.get("username", "").strip()).first()
        if user and user.active and user.check_password(request.form.get("password", "")):
            login_user(user, remember=bool(request.form.get("remember")))
            log_action("login", "User", user.id, username=user.username)
            db.session.commit()
            nxt = request.args.get("next")
            if not nxt or not nxt.startswith("/") or nxt.startswith("//"):
                nxt = url_for("dashboard.index")
            return redirect(nxt)
        log_action("login_failed", "User", None, request.form.get("username", "")[:60], username="anonymous")
        db.session.commit()
        flash("Invalid username or password.", "danger")
    return render_template("auth/login.html")


@bp.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        if not current_user.check_password(request.form.get("current", "")):
            flash("Current password is incorrect.", "danger")
        elif len(request.form.get("new", "")) < 8:
            flash("New password must be at least 8 characters.", "danger")
        elif request.form.get("new") != request.form.get("confirm"):
            flash("Passwords do not match.", "danger")
        else:
            current_user.set_password(request.form["new"])
            log_action("password_change", "User", current_user.id)
            db.session.commit()
            flash("Password updated.", "success")
    return render_template("auth/profile.html")
