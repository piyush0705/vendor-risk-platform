"""
Load realistic demo data: users, 12 fictional vendors with BIAs, completed
assessments, auto-generated risks, mitigation progress, certifications,
security-rating history, monitoring alerts and FAIR analyses.

All vendor names are fictional.

Usage:  flask --app run seed      (or)      python seed.py
"""
import random
from datetime import date, datetime, timedelta

from app.extensions import db
from app.models import (utcnow, Assessment, AssessmentResponse, AuditLog, BusinessImpact, Certification, MitigationAction,
                        MonitoringEvent, QuantAnalysis, Risk, SecurityRating, User, Vendor)
from app.services.control_library import CONTROLS
from app.services.monitoring import RATING_FACTORS, run_scan
from app.services.quant import run_fair, suggest_inputs
from app.services.scoring import (TREATMENT_SLA_DAYS, generate_risks_from_assessment, matrix_level,
                                  recalculate_vendor, score_assessment)

TODAY = date.today()

USERS = [
    ("admin", "Admin@123", "admin", "Aoife Byrne", "aoife.byrne@example.com"),
    ("analyst", "Analyst@123", "analyst", "Ciarán Walsh", "ciaran.walsh@example.com"),
    ("viewer", "Viewer@123", "viewer", "Niamh Kelly", "niamh.kelly@example.com"),
]

# name, service type, country, description, owner, spend, maturity(0-1), months since assessed, BIA dict, certs
VENDORS = [
    dict(name="CloudCore Hosting", service_type="Infrastructure / Hosting", country="Ireland", domain="cloudcore-hosting.example",
         desc="IaaS hosting of the core banking web platform and customer database.", owner="Head of IT Infrastructure",
         spend=480000, maturity=0.88, months=4, status="Active",
         bia=dict(data_types=["pii", "financial", "credentials"], data_volume=5, access_level=4, c=5, i=5, a=5, fin=5, op=5, reg=5, rep=5,
                  critical=True, subst=5, rto=4, outage=350000),
         certs=[("ISO 27001", 400), ("SOC 2 Type II", 200)]),
    dict(name="PayStream Payments", service_type="Payment Processing", country="Netherlands", domain="paystream.example",
         desc="Card acquiring and payment gateway for online and in-branch transactions.", owner="Head of Payments",
         spend=620000, maturity=0.80, months=7, status="Active",
         bia=dict(data_types=["pii", "financial"], data_volume=5, access_level=3, c=5, i=5, a=5, fin=5, op=5, reg=5, rep=5,
                  critical=True, subst=4, rto=2, outage=500000),
         certs=[("PCI DSS v4.0 AOC", 120), ("ISO 27001", 35)]),
    dict(name="TalentWorks HR Cloud", service_type="HR / Payroll", country="United Kingdom", domain="talentworks.example",
         desc="SaaS HR information system and payroll for 2,400 employees.", owner="HR Director",
         spend=145000, maturity=0.55, months=11, status="Active",
         bia=dict(data_types=["pii", "special", "financial"], data_volume=2, access_level=2, c=5, i=4, a=3, fin=3, op=3, reg=5, rep=4,
                  critical=False, subst=3, rto=48, outage=20000),
         certs=[("ISO 27001", -20)]),
    dict(name="InsightLoop Analytics", service_type="Data Analytics", country="United States", domain="insightloop.example",
         desc="Customer behaviour analytics platform receiving pseudonymised transaction data.", owner="Chief Data Officer",
         spend=210000, maturity=0.38, months=9, status="Under Review",
         bia=dict(data_types=["pii", "financial", "confidential"], data_volume=5, access_level=3, c=5, i=3, a=2, fin=4, op=2, reg=5, rep=5,
                  critical=False, subst=2, rto=168, outage=5000),
         certs=[]),
    dict(name="SecureNet Managed Services", service_type="Managed IT Services", country="Ireland", domain="securenet-ms.example",
         desc="Managed SOC, firewall and endpoint management with privileged remote access.", owner="CISO",
         spend=390000, maturity=0.72, months=5, status="Active",
         bia=dict(data_types=["credentials", "confidential", "pii"], data_volume=3, access_level=4, c=5, i=5, a=4, fin=4, op=5, reg=4, rep=4,
                  critical=True, subst=4, rto=8, outage=80000),
         certs=[("ISO 27001", 290), ("Cyber Essentials Plus", 45)]),
    dict(name="DevForge Solutions", service_type="Software Development", country="Poland", domain="devforge.example",
         desc="Outsourced development of the mobile banking app; access to source code and test environments.", owner="Head of Digital",
         spend=330000, maturity=0.47, months=13, status="Active",
         bia=dict(data_types=["ip", "confidential", "credentials"], data_volume=1, access_level=3, c=4, i=5, a=3, fin=3, op=3, reg=3, rep=4,
                  critical=False, subst=3, rto=120, outage=10000),
         certs=[]),
    dict(name="ComsLink Telecom", service_type="Telecommunications", country="Ireland", domain="comslink.example",
         desc="WAN, MPLS and branch internet connectivity.", owner="Head of IT Infrastructure",
         spend=260000, maturity=0.66, months=10, status="Active",
         bia=dict(data_types=["confidential"], data_volume=0, access_level=3, c=3, i=3, a=5, fin=4, op=5, reg=3, rep=3,
                  critical=True, subst=3, rto=4, outage=150000),
         certs=[("ISO 27001", 500)]),
    dict(name="DocuVault Archiving", service_type="Cloud / SaaS", country="Germany", domain="docuvault.example",
         desc="Long-term archiving of customer contracts and KYC documents.", owner="Head of Operations",
         spend=75000, maturity=0.61, months=20, status="Active",
         bia=dict(data_types=["pii", "special"], data_volume=4, access_level=1, c=5, i=4, a=2, fin=2, op=2, reg=5, rep=4,
                  critical=False, subst=3, rto=168, outage=2000),
         certs=[("ISO 27001", 50), ("ISO 27701", 50)]),
    dict(name="BrightDesk Support", service_type="Cloud / SaaS", country="Ireland", domain="brightdesk.example",
         desc="Customer service ticketing and live chat platform.", owner="Head of Customer Experience",
         spend=58000, maturity=0.77, months=8, status="Active",
         bia=dict(data_types=["pii"], data_volume=4, access_level=2, c=4, i=3, a=3, fin=2, op=3, reg=4, rep=4,
                  critical=False, subst=2, rto=24, outage=8000),
         certs=[("SOC 2 Type II", 160)]),
    dict(name="GreenLeaf Facilities", service_type="Physical Security", country="Ireland", domain="greenleaf-fm.example",
         desc="Building management, CCTV and access-card system for head office.", owner="Facilities Manager",
         spend=95000, maturity=0.42, months=26, status="Active",
         bia=dict(data_types=["pii"], data_volume=2, access_level=1, c=2, i=2, a=2, fin=1, op=2, reg=2, rep=2,
                  critical=False, subst=1, rto=168, outage=1000),
         certs=[]),
    dict(name="Apex Legal Advisors", service_type="Professional Services", country="Ireland", domain="apexlegal.example",
         desc="External legal counsel with access to confidential litigation files.", owner="General Counsel",
         spend=180000, maturity=0.58, months=15, status="Active",
         bia=dict(data_types=["confidential", "pii"], data_volume=1, access_level=0, c=4, i=2, a=1, fin=2, op=1, reg=3, rep=4,
                  critical=False, subst=2, rto=336, outage=0),
         certs=[]),
    dict(name="NovaSign E-Signature", service_type="Cloud / SaaS", country="France", domain="novasign.example",
         desc="Electronic signature service for loan agreements (onboarding in progress).", owner="Head of Lending",
         spend=40000, maturity=None, months=None, status="Onboarding",
         bia=dict(data_types=["pii", "financial"], data_volume=3, access_level=2, c=4, i=5, a=3, fin=3, op=3, reg=4, rep=3,
                  critical=False, subst=3, rto=24, outage=15000),
         certs=[("ISO 27001", 600), ("eIDAS QTSP", 300)]),
]

CONTACTS = ["Mark O'Brien", "Sofia Jansen", "Liam Murphy", "Emma Fischer", "Tomasz Nowak", "Grace Doyle", "Lucas Martin",
            "Hannah Schmidt", "Sean Gallagher", "Chloe Ryan", "Daniel Moreau", "Ella Brennan"]


def answer_for(rng, maturity, control):
    """Draw an answer: key controls are a little more likely to be in place at mature vendors."""
    p = maturity + (0.06 if control["weight"] == 3 else 0) - (0.05 if control["weight"] == 1 else 0)
    x = rng.random()
    if rng.random() < 0.03:
        return "na"
    if x < p:
        return "yes"
    if x < p + (1 - p) * 0.55:
        return "partial"
    return "no"


def seed():
    db.drop_all()
    db.create_all()
    rng = random.Random(2026)

    for username, pw, role, name, email in USERS:
        u = User(username=username, role=role, full_name=name, email=email)
        u.set_password(pw)
        db.session.add(u)
    db.session.flush()
    analyst = User.query.filter_by(username="analyst").first()

    for idx, spec in enumerate(VENDORS):
        b = spec["bia"]
        start = TODAY - timedelta(days=rng.randint(400, 1600))
        v = Vendor(name=spec["name"], legal_name=spec["name"] + (" Ltd" if spec["country"] in ("Ireland", "United Kingdom") else " B.V." if spec["country"] == "Netherlands" else " GmbH" if spec["country"] == "Germany" else " Inc." if spec["country"] == "United States" else " S.A." if spec["country"] == "France" else " Sp. z o.o."),
                   service_type=spec["service_type"], service_description=spec["desc"], country=spec["country"],
                   website=f"https://www.{spec['domain']}", domain=spec["domain"], contact_name=CONTACTS[idx],
                   contact_email=f"security@{spec['domain']}", business_owner=spec["owner"], status=spec["status"],
                   contract_start=start, contract_end=start + timedelta(days=365 * 3) if idx % 4 else TODAY + timedelta(days=rng.randint(20, 80)),
                   annual_spend=spec["spend"],
                   created_at=datetime.combine(start, datetime.min.time()) if spec["maturity"] is not None else utcnow() - timedelta(days=10))
        db.session.add(v)
        db.session.add(BusinessImpact(vendor=v, data_types=b["data_types"], data_volume=b["data_volume"], access_level=b["access_level"],
                                      confidentiality_impact=b["c"], integrity_impact=b["i"], availability_impact=b["a"],
                                      financial_impact=b["fin"], operational_impact=b["op"], regulatory_impact=b["reg"],
                                      reputational_impact=b["rep"], supports_critical_function=b["critical"],
                                      substitutability=b["subst"], rto_hours=b["rto"], estimated_outage_cost_per_day=b["outage"]))
        for cname, days in spec["certs"]:
            exp = TODAY + timedelta(days=days)
            db.session.add(Certification(vendor=v, name=cname, issuer=rng.choice(["BSI", "NSAI", "DNV", "Schellman", "A-LIGN", "Coalfire"]),
                                         issued_on=exp - timedelta(days=365 * (3 if "ISO" in cname else 1)), expires_on=exp,
                                         scope=f"Services provided by {spec['name']}"))
        db.session.flush()
        recalculate_vendor(v)

        # Rating history: weekly for 16 weeks
        if spec["maturity"] is not None:
            base = 45 + spec["maturity"] * 50
            score = base + rng.gauss(0, 5)
            for w in range(16, 0, -1):
                score = max(20, min(98, 0.8 * score + 0.2 * base + rng.gauss(0, 3)))
                if spec["name"] == "InsightLoop Analytics" and w <= 3:
                    score -= 4
                factors = {f: max(0, min(100, round(score + rng.gauss(0, 9)))) for f in RATING_FACTORS}
                db.session.add(SecurityRating(vendor=v, recorded_on=TODAY - timedelta(weeks=w), score=round(score), factors=factors))
                v.external_rating = round(score)

        if spec["maturity"] is None:
            # Onboarding vendor: questionnaire sent, partially completed by vendor
            a = Assessment(vendor=v, title=f"{TODAY.year} Pre-contract Security Due Diligence", status="Sent to Vendor",
                           assessor=analyst, due_date=TODAY + timedelta(days=14),
                           created_at=utcnow() - timedelta(days=6))
            db.session.add(a)
            for c in CONTROLS[:14]:
                db.session.add(AssessmentResponse(assessment=a, control_id=c["id"], answer=answer_for(rng, 0.8, c),
                                                  evidence="See trust centre" if rng.random() < 0.5 else ""))
            db.session.flush()
            score_assessment(a)
            continue

        # Previous year's assessment (for history) for some vendors
        submitted = utcnow() - timedelta(days=int(spec["months"] * 30.4))
        if spec["months"] < 12 and idx % 2 == 0:
            old = Assessment(vendor=v, title=f"{submitted.year - 1} Annual Security Assessment", status="Reviewed", assessor=analyst,
                             created_at=submitted - timedelta(days=400), submitted_at=submitted - timedelta(days=380),
                             reviewed_at=submitted - timedelta(days=375), submitted_by=CONTACTS[idx] + " (vendor portal)")
            db.session.add(old)
            for c in CONTROLS:
                db.session.add(AssessmentResponse(assessment=old, control_id=c["id"], answer=answer_for(rng, spec["maturity"] - 0.12, c),
                                                  evidence="Policy pack v1" if rng.random() < 0.6 else ""))
            db.session.flush()
            score_assessment(old)

        a = Assessment(vendor=v, title=f"{submitted.year} Annual Security Assessment", status="Reviewed", assessor=analyst,
                       created_at=submitted - timedelta(days=21), due_date=(submitted - timedelta(days=1)).date(),
                       submitted_at=submitted, reviewed_at=submitted + timedelta(days=5),
                       submitted_by=CONTACTS[idx] + " (vendor portal)",
                       reviewer_notes="Evidence sampled for key controls. Gaps raised in risk register and agreed with vendor.")
        db.session.add(a)
        for c in CONTROLS:
            ans = answer_for(rng, spec["maturity"], c)
            has_ev = ans in ("yes", "partial") and rng.random() < 0.8
            db.session.add(AssessmentResponse(
                assessment=a, control_id=c["id"], answer=ans,
                evidence=rng.choice(["ISMS Policy v4.2", "SOC 2 report s.4", "Pen test summary 2026", "Screenshot pack", "DR test report",
                                     "Trust centre", "IR plan v3"]) if has_ev else "",
                verified=has_ev and rng.random() < 0.6,
                comment="Roadmap item for next quarter" if ans == "partial" and rng.random() < 0.4 else ""))
        db.session.flush()
        score_assessment(a)
        generate_risks_from_assessment(a, owner=spec["owner"])
        db.session.flush()

        # Backdate risks & actions and simulate treatment progress
        for r in v.risks:
            r.created_at = submitted + timedelta(days=5)
            r.due_date = (submitted + timedelta(days=5 + TREATMENT_SLA_DAYS[matrix_level(r.score)])).date()
            for act in r.actions:
                act.due_date = r.due_date
                act.created_at = r.created_at
                roll = rng.random()
                if roll < 0.35:
                    act.status, act.completed_at = "Completed", r.created_at + timedelta(days=rng.randint(10, 80))
                elif roll < 0.65:
                    act.status = "In Progress"
                act.cost_estimate = rng.choice([0, 5000, 12000, 25000, 40000])
            if r.actions and all(x.status == "Completed" for x in r.actions):
                r.status = "Closed" if rng.random() < 0.6 else "In Treatment"
                r.residual_likelihood = max(1, r.likelihood - 2)
                r.residual_impact = r.impact
                if r.status == "Closed":
                    r.closed_at = utcnow() - timedelta(days=rng.randint(1, 30))
            elif any(x.status != "Not Started" for x in r.actions):
                r.status = "In Treatment"
                r.residual_likelihood = max(1, r.likelihood - 1)
            if r.level == "Low" and rng.random() < 0.5:
                r.treatment, r.status = "Accept", "Accepted"
                r.acceptance_justification = (f"Low residual exposure; compensating controls in place. Accepted by {spec['owner']} "
                                              f"for 12 months pending next reassessment.")
        recalculate_vendor(v)

    # Additional manual / strategic risks
    by = {v.name: v for v in Vendor.query.all()}
    extra = [
        ("CloudCore Hosting", "Concentration risk: single hosting provider for all customer-facing services", "Concentration", 3, 5,
         "All digital channels depend on one IaaS provider in one region. Prolonged outage would breach DORA operational resilience expectations.",
         "Transfer"),
        ("InsightLoop Analytics", "Transfer of customer data to US without completed transfer impact assessment", "Compliance", 4, 4,
         "Data shared under SCCs but TIA not finalised following vendor change of sub-processor.", "Mitigate"),
        ("DevForge Solutions", "Source code exfiltration via developer endpoints", "Application Security", 3, 4,
         "Contract developers use personal laptops without EDR to access repositories.", "Mitigate"),
    ]
    for vname, title, cat, l, i, desc, treat in extra:
        v = by[vname]
        r = Risk(vendor=v, title=title, category=cat, likelihood=l, impact=i, description=desc, treatment=treat, status="Open",
                 owner=v.business_owner, source="Manual", due_date=TODAY + timedelta(days=45),
                 created_at=utcnow() - timedelta(days=20))
        db.session.add(r)
        db.session.add(MitigationAction(risk=r, title=f"Agree remediation plan with {vname}", owner=v.business_owner,
                                        due_date=TODAY + timedelta(days=21), status="In Progress"))
    db.session.flush()

    # Curated monitoring events
    curated = [
        ("InsightLoop Analytics", "Data Breach Report", "Critical", "Public report of security incident at InsightLoop Analytics",
         "Regulator notification indicates unauthorised access to an analytics data store. Confirm whether our pseudonymised data is affected and assess GDPR Art. 33 obligations.", 3),
        ("DevForge Solutions", "Dark Web Exposure", "High", "37 employee credentials found in breach dump",
         "Credentials for devforge.example identified in a newly published combo list. Confirm forced resets and MFA coverage.", 9),
        ("TalentWorks HR Cloud", "Vulnerability Disclosure", "High", "Exploitable vulnerability CVE-2026-41877 on vendor-exposed asset",
         "Critical RCE in vendor's file-transfer appliance listed in CISA KEV. Request remediation timeline.", 5),
        ("PayStream Payments", "SLA Breach", "Medium", "Payment gateway availability 99.71% vs 99.95% SLA",
         "Monthly service report shows two outages totalling 2h 05m. Service credits applicable.", 15),
        ("CloudCore Hosting", "Regulatory Action", "Info", "Vendor designated critical ICT third-party provider under DORA",
         "ESAs designation means direct oversight by Lead Overseer. Update exit strategy documentation.", 30),
    ]
    for vname, typ, sev, title, desc, days in curated:
        db.session.add(MonitoringEvent(vendor=by[vname], event_type=typ, severity=sev, title=title, description=desc,
                                       source="Threat intelligence analyst", fingerprint=f"curated-{title[:40]}",
                                       detected_at=utcnow() - timedelta(days=days),
                                       acknowledged=sev == "Info", acknowledged_by="Aoife Byrne" if sev == "Info" else None))
    db.session.flush()

    # Run today's monitoring scan (ratings + internal checks)
    run_scan(Vendor.query.all())

    # FAIR analyses for highest-risk vendors
    for v in sorted(Vendor.query.all(), key=lambda v: -(v.inherent_risk or 0))[:6]:
        p = suggest_inputs(v)
        res = run_fair(p, iterations=20000, seed=v.id)
        db.session.add(QuantAnalysis(vendor=v, scenario=f"Compromise of {v.name} leading to data breach or service outage",
                                     inputs=p, results=res, created_by="Ciarán Walsh"))

    for v in Vendor.query.all():
        recalculate_vendor(v)
    AuditLog.query.delete()
    db.session.add(AuditLog(username="system", action="seed", entity="Database", details="Demo data loaded"))
    db.session.commit()


if __name__ == "__main__":
    from app import create_app

    app = create_app()
    with app.app_context():
        seed()
    print("Demo data loaded. Log in as admin / Admin@123")
