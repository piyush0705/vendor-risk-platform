import json
import secrets
from datetime import date, datetime, timedelta, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import db, login_manager


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class JSONText(db.TypeDecorator):
    """Stores JSON-serialisable Python values in a TEXT column."""

    impl = db.Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else json.dumps(value)

    def process_result_value(self, value, dialect):
        return None if value is None else json.loads(value)


# --------------------------------------------------------------------------- users
class User(UserMixin, db.Model):
    ROLES = ("admin", "analyst", "viewer")

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="analyst")
    password_hash = db.Column(db.String(256), nullable=False)
    active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=utcnow)

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)

    @property
    def is_active(self):
        return self.active

    @property
    def can_edit(self):
        return self.role in ("admin", "analyst")

    @property
    def is_admin(self):
        return self.role == "admin"


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# --------------------------------------------------------------------------- vendors
class Vendor(db.Model):
    STATUSES = ("Onboarding", "Active", "Under Review", "Suspended", "Offboarded")
    SERVICE_TYPES = (
        "Cloud / SaaS", "Infrastructure / Hosting", "Managed IT Services", "Payment Processing",
        "Professional Services", "Software Development", "Data Analytics", "HR / Payroll",
        "Telecommunications", "Physical Security", "Other",
    )

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False, unique=True)
    legal_name = db.Column(db.String(200))
    service_type = db.Column(db.String(60))
    service_description = db.Column(db.Text)
    country = db.Column(db.String(60))
    website = db.Column(db.String(200))
    domain = db.Column(db.String(120))
    contact_name = db.Column(db.String(120))
    contact_email = db.Column(db.String(120))
    business_owner = db.Column(db.String(120))
    status = db.Column(db.String(30), default="Onboarding")
    contract_start = db.Column(db.Date)
    contract_end = db.Column(db.Date)
    annual_spend = db.Column(db.Float, default=0)
    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)

    # Cached results (recomputed by services.scoring.recalculate_vendor)
    inherent_risk = db.Column(db.Float)          # 0-100
    control_effectiveness = db.Column(db.Float)  # 0-100 (%)
    residual_risk = db.Column(db.Float)          # 0-100
    risk_rating = db.Column(db.String(20))       # Critical/High/Medium/Low
    tier = db.Column(db.Integer)                 # 1 (critical) .. 4 (low)
    external_rating = db.Column(db.Integer)      # 0-100 simulated outside-in security rating
    last_assessed = db.Column(db.Date)
    next_review_date = db.Column(db.Date)

    bia = db.relationship("BusinessImpact", uselist=False, back_populates="vendor", cascade="all, delete-orphan")
    assessments = db.relationship("Assessment", back_populates="vendor", cascade="all, delete-orphan",
                                  order_by="desc(Assessment.created_at)")
    risks = db.relationship("Risk", back_populates="vendor", cascade="all, delete-orphan")
    certifications = db.relationship("Certification", back_populates="vendor", cascade="all, delete-orphan")
    events = db.relationship("MonitoringEvent", back_populates="vendor", cascade="all, delete-orphan",
                             order_by="desc(MonitoringEvent.detected_at)")
    ratings = db.relationship("SecurityRating", back_populates="vendor", cascade="all, delete-orphan",
                              order_by="SecurityRating.recorded_on")
    quant_analyses = db.relationship("QuantAnalysis", back_populates="vendor", cascade="all, delete-orphan",
                                     order_by="desc(QuantAnalysis.created_at)")

    @property
    def latest_assessment(self):
        done = [a for a in self.assessments if a.status in ("Submitted", "Reviewed")]
        if not done:
            return None
        return max(done, key=lambda a: (a.submitted_at or a.created_at or datetime.min, a.id or 0))

    @property
    def open_risks(self):
        return [r for r in self.risks if r.status not in ("Closed",)]

    @property
    def review_overdue(self):
        return self.next_review_date is not None and self.next_review_date < date.today()

    @property
    def contract_days_left(self):
        if not self.contract_end:
            return None
        return (self.contract_end - date.today()).days


class BusinessImpact(db.Model):
    """Business Impact Assessment (BIA) / inherent-risk profiling for a vendor."""

    DATA_TYPES = [
        ("pii", "Personal data (PII)", 3),
        ("special", "Special-category data (health, biometric etc.)", 5),
        ("financial", "Financial / payment card data", 4),
        ("credentials", "Authentication credentials / secrets", 4),
        ("ip", "Intellectual property / trade secrets", 3),
        ("confidential", "Confidential business information", 2),
        ("public", "Public information only", 0),
    ]
    ACCESS_LEVELS = [
        (0, "No access to our systems or network"),
        (1, "Access to isolated / sandbox environments only"),
        (2, "User-level access to business applications"),
        (3, "Network-level connectivity (VPN / API integration)"),
        (4, "Privileged / administrative access to our systems"),
    ]
    VOLUME_BANDS = [
        (0, "None"),
        (1, "< 1,000 records"),
        (2, "1,000 - 10,000 records"),
        (3, "10,000 - 100,000 records"),
        (4, "100,000 - 1 million records"),
        (5, "> 1 million records"),
    ]

    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id"), nullable=False, unique=True)
    vendor = db.relationship("Vendor", back_populates="bia")

    data_types = db.Column(JSONText, default=list)
    data_volume = db.Column(db.Integer, default=0)
    access_level = db.Column(db.Integer, default=0)
    # CIA + business impact ratings (1 = negligible .. 5 = severe)
    confidentiality_impact = db.Column(db.Integer, default=1)
    integrity_impact = db.Column(db.Integer, default=1)
    availability_impact = db.Column(db.Integer, default=1)
    financial_impact = db.Column(db.Integer, default=1)
    operational_impact = db.Column(db.Integer, default=1)
    regulatory_impact = db.Column(db.Integer, default=1)
    reputational_impact = db.Column(db.Integer, default=1)
    supports_critical_function = db.Column(db.Boolean, default=False)
    substitutability = db.Column(db.Integer, default=3)  # 1 easy .. 5 impossible to replace quickly
    rto_hours = db.Column(db.Integer, default=72)
    estimated_outage_cost_per_day = db.Column(db.Float, default=0)
    notes = db.Column(db.Text)
    impact_score = db.Column(db.Float)  # 0-100
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)


# --------------------------------------------------------------------------- assessments
class Assessment(db.Model):
    STATUSES = ("Draft", "Sent to Vendor", "Submitted", "Reviewed")

    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id"), nullable=False)
    vendor = db.relationship("Vendor", back_populates="assessments")
    title = db.Column(db.String(200), nullable=False)
    status = db.Column(db.String(30), default="Draft")
    assessor_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    assessor = db.relationship("User")
    access_token = db.Column(db.String(64), unique=True, default=lambda: secrets.token_urlsafe(24))
    created_at = db.Column(db.DateTime, default=utcnow)
    due_date = db.Column(db.Date)
    submitted_at = db.Column(db.DateTime)
    reviewed_at = db.Column(db.DateTime)
    submitted_by = db.Column(db.String(120))
    reviewer_notes = db.Column(db.Text)

    control_effectiveness = db.Column(db.Float)
    domain_scores = db.Column(JSONText)      # {domain: pct}
    framework_scores = db.Column(JSONText)   # {framework: pct}
    answered = db.Column(db.Integer, default=0)

    responses = db.relationship("AssessmentResponse", back_populates="assessment", cascade="all, delete-orphan")

    def response_map(self):
        return {r.control_id: r for r in self.responses}


class AssessmentResponse(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    assessment_id = db.Column(db.Integer, db.ForeignKey("assessment.id"), nullable=False)
    assessment = db.relationship("Assessment", back_populates="responses")
    control_id = db.Column(db.String(20), nullable=False)
    answer = db.Column(db.String(10))      # yes / partial / no / na
    comment = db.Column(db.Text)
    evidence = db.Column(db.String(300))   # evidence reference / document name / URL
    verified = db.Column(db.Boolean, default=False)  # evidence verified by analyst

    __table_args__ = (db.UniqueConstraint("assessment_id", "control_id"),)


# --------------------------------------------------------------------------- risk register
class Risk(db.Model):
    STATUSES = ("Open", "In Treatment", "Accepted", "Transferred", "Closed")
    TREATMENTS = ("Mitigate", "Accept", "Transfer", "Avoid")

    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id"), nullable=False)
    vendor = db.relationship("Vendor", back_populates="risks")
    assessment_id = db.Column(db.Integer, db.ForeignKey("assessment.id"))
    control_id = db.Column(db.String(20))
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    category = db.Column(db.String(60))
    likelihood = db.Column(db.Integer, default=3)  # 1..5 inherent
    impact = db.Column(db.Integer, default=3)      # 1..5 inherent
    residual_likelihood = db.Column(db.Integer)
    residual_impact = db.Column(db.Integer)
    treatment = db.Column(db.String(20), default="Mitigate")
    status = db.Column(db.String(20), default="Open")
    owner = db.Column(db.String(120))
    due_date = db.Column(db.Date)
    acceptance_justification = db.Column(db.Text)
    source = db.Column(db.String(30), default="Manual")  # Assessment / Monitoring / Manual
    created_at = db.Column(db.DateTime, default=utcnow)
    updated_at = db.Column(db.DateTime, default=utcnow, onupdate=utcnow)
    closed_at = db.Column(db.DateTime)

    actions = db.relationship("MitigationAction", back_populates="risk", cascade="all, delete-orphan",
                              order_by="MitigationAction.due_date")

    @property
    def score(self):
        return (self.likelihood or 0) * (self.impact or 0)

    @property
    def residual_score(self):
        l = self.residual_likelihood or self.likelihood
        i = self.residual_impact or self.impact
        return (l or 0) * (i or 0)

    @property
    def level(self):
        from .services.scoring import matrix_level
        return matrix_level(self.score)

    @property
    def residual_level(self):
        from .services.scoring import matrix_level
        return matrix_level(self.residual_score)

    @property
    def overdue(self):
        return self.due_date and self.due_date < date.today() and self.status in ("Open", "In Treatment")

    @property
    def progress(self):
        if not self.actions:
            return 0
        done = sum(1 for a in self.actions if a.status == "Completed")
        return round(100 * done / len(self.actions))


class MitigationAction(db.Model):
    STATUSES = ("Not Started", "In Progress", "Completed", "Blocked")

    id = db.Column(db.Integer, primary_key=True)
    risk_id = db.Column(db.Integer, db.ForeignKey("risk.id"), nullable=False)
    risk = db.relationship("Risk", back_populates="actions")
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    owner = db.Column(db.String(120))
    due_date = db.Column(db.Date)
    status = db.Column(db.String(20), default="Not Started")
    cost_estimate = db.Column(db.Float, default=0)
    created_at = db.Column(db.DateTime, default=utcnow)
    completed_at = db.Column(db.DateTime)

    @property
    def overdue(self):
        return self.due_date and self.due_date < date.today() and self.status != "Completed"


# --------------------------------------------------------------------------- monitoring
class Certification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id"), nullable=False)
    vendor = db.relationship("Vendor", back_populates="certifications")
    name = db.Column(db.String(100), nullable=False)   # e.g. ISO 27001, SOC 2 Type II
    issuer = db.Column(db.String(120))
    issued_on = db.Column(db.Date)
    expires_on = db.Column(db.Date)
    scope = db.Column(db.String(300))

    @property
    def days_to_expiry(self):
        return (self.expires_on - date.today()).days if self.expires_on else None

    @property
    def state(self):
        d = self.days_to_expiry
        if d is None:
            return "Unknown"
        if d < 0:
            return "Expired"
        if d <= 60:
            return "Expiring"
        return "Valid"


class SecurityRating(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id"), nullable=False)
    vendor = db.relationship("Vendor", back_populates="ratings")
    recorded_on = db.Column(db.Date, default=date.today)
    score = db.Column(db.Integer, nullable=False)   # 0-100
    factors = db.Column(JSONText)                    # {factor: score}


class MonitoringEvent(db.Model):
    SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
    TYPES = (
        "Data Breach Report", "Vulnerability Disclosure", "Security Rating Drop", "Certification Expiry",
        "Contract Expiry", "Review Overdue", "SLA Breach", "Dark Web Exposure", "Mitigation Overdue",
        "Regulatory Action", "Financial Distress",
    )

    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id"), nullable=False)
    vendor = db.relationship("Vendor", back_populates="events")
    event_type = db.Column(db.String(60), nullable=False)
    severity = db.Column(db.String(20), default="Medium")
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)
    source = db.Column(db.String(120))
    detected_at = db.Column(db.DateTime, default=utcnow)
    fingerprint = db.Column(db.String(200), index=True)  # de-duplication key
    acknowledged = db.Column(db.Boolean, default=False)
    acknowledged_by = db.Column(db.String(120))
    acknowledged_at = db.Column(db.DateTime)
    resolution_note = db.Column(db.Text)


# --------------------------------------------------------------------------- quantitative
class QuantAnalysis(db.Model):
    """FAIR-style Monte Carlo loss exposure analysis for a vendor scenario."""

    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id"), nullable=False)
    vendor = db.relationship("Vendor", back_populates="quant_analyses")
    scenario = db.Column(db.String(200), nullable=False)
    inputs = db.Column(JSONText, nullable=False)
    results = db.Column(JSONText, nullable=False)
    created_by = db.Column(db.String(120))
    created_at = db.Column(db.DateTime, default=utcnow)


# --------------------------------------------------------------------------- audit
class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=utcnow, index=True)
    username = db.Column(db.String(64))
    action = db.Column(db.String(60))
    entity = db.Column(db.String(60))
    entity_id = db.Column(db.Integer)
    details = db.Column(db.Text)


def log_action(action, entity, entity_id=None, details=None, username=None):
    from flask_login import current_user

    if username is None:
        try:
            username = current_user.username if current_user.is_authenticated else "system"
        except Exception:
            username = "system"
    db.session.add(AuditLog(username=username, action=action, entity=entity,
                            entity_id=entity_id, details=details))


REVIEW_FREQUENCY_DAYS = {1: 180, 2: 365, 3: 730, 4: 1095}


def review_interval(tier):
    return timedelta(days=REVIEW_FREQUENCY_DAYS.get(tier or 4, 365))
