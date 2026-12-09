import os
from datetime import date

import click
from flask import Flask, render_template

from config import Config
from .extensions import csrf, db, login_manager


def create_app(config_class=Config):
    app = Flask(__name__, instance_relative_config=False)
    app.config.from_object(config_class)
    os.makedirs(os.path.join(os.path.dirname(os.path.dirname(__file__)), "instance"), exist_ok=True)

    db.init_app(app)
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "warning"

    from .routes import admin, assessments, auth, dashboard, frameworks, monitoring, quant, reports, risks, vendors
    for bp in (auth.bp, dashboard.bp, vendors.bp, assessments.bp, risks.bp, quant.bp, monitoring.bp,
               reports.bp, frameworks.bp, admin.bp):
        app.register_blueprint(bp)

    from .services.scoring import RATING_COLOURS, TIER_LABELS
    from .services.control_library import DOMAINS, FRAMEWORKS

    @app.template_filter("eur")
    def eur(value, decimals=0):
        if value is None:
            return "-"
        if abs(value) >= 1_000_000:
            return f"€{value / 1_000_000:,.2f}M"
        if abs(value) >= 10_000:
            return f"€{value / 1_000:,.0f}k"
        return f"€{value:,.{decimals}f}"

    @app.template_filter("dt")
    def fmt_date(value, fmt="%d %b %Y"):
        return value.strftime(fmt) if value else "-"

    @app.template_filter("num")
    def fmt_num(value, decimals=0):
        return "-" if value is None else f"{value:,.{decimals}f}"

    @app.context_processor
    def inject_globals():
        return dict(ORG=app.config["ORGANISATION_NAME"], RATING_COLOURS=RATING_COLOURS, TIER_LABELS=TIER_LABELS,
                    DOMAINS=DOMAINS, FRAMEWORKS=FRAMEWORKS, today=date.today())

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("error.html", code=403, message="You do not have permission to perform this action."), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template("error.html", code=404, message="The requested page was not found."), 404

    @app.cli.command("init-db")
    @click.option("--drop", is_flag=True, help="Drop existing tables first.")
    def init_db(drop):
        """Create database tables."""
        if drop:
            db.drop_all()
        db.create_all()
        click.echo("Database initialised.")

    @app.cli.command("seed")
    def seed_cmd():
        """Reset the database and load realistic demo data."""
        from seed import seed
        seed()
        click.echo("Demo data loaded. Log in as admin / Admin@123")

    @app.cli.command("monitor")
    def monitor_cmd():
        """Run a continuous-monitoring scan across all vendors (schedule with cron)."""
        from .models import Vendor
        from .services.monitoring import run_scan
        events = run_scan(Vendor.query.all())
        db.session.commit()
        click.echo(f"Monitoring scan complete: {len(events)} new events.")

    @app.cli.command("create-user")
    @click.argument("username")
    @click.argument("password")
    @click.option("--role", default="analyst", type=click.Choice(["admin", "analyst", "viewer"]))
    @click.option("--name", default=None)
    def create_user(username, password, role, name):
        """Create a user account."""
        from .models import User
        u = User(username=username, full_name=name or username, email=f"{username}@example.com", role=role)
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        click.echo(f"User {username} created with role {role}.")

    with app.app_context():
        db.create_all()

    return app
