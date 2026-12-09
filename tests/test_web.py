from app.extensions import db
from app.models import Assessment, Risk, Vendor
from app.services.control_library import CONTROLS


def test_login_required(client):
    assert client.get("/").status_code == 302
    assert "/login" in client.get("/vendors/").headers["Location"]


def test_bad_login(client):
    r = client.post("/login", data={"username": "admin", "password": "wrong"}, follow_redirects=True)
    assert b"Invalid username or password" in r.data


def test_all_pages_render(admin, app):
    v = Vendor.query.filter_by(name="CloudCore Hosting").first()
    a = v.latest_assessment
    r = Risk.query.first()
    q = v.quant_analyses[0]
    pages = ["/", "/vendors/", "/vendors/new", f"/vendors/{v.id}", f"/vendors/{v.id}/edit", f"/vendors/{v.id}/bia",
             "/assessments/", f"/assessments/{a.id}", f"/assessments/{a.id}/fill", "/risks/", "/risks/?all=1",
             "/risks/new", f"/risks/{r.id}", f"/risks/{r.id}/edit", "/risks/actions", "/risks/actions?status=overdue",
             "/quant/", f"/quant/new/{v.id}", f"/quant/{q.id}", "/monitoring/", "/monitoring/?all=1", "/frameworks/",
             "/frameworks/?fw=GDPR", "/reports/", "/admin/users", "/admin/audit", "/profile"]
    for tab in ("overview", "assessments", "risks", "quant", "monitoring"):
        pages.append(f"/vendors/{v.id}?tab={tab}")
    for p in pages:
        resp = admin.get(p)
        assert resp.status_code == 200, p


def test_reports_download(admin):
    v = Vendor.query.first()
    r = admin.get(f"/reports/vendor/{v.id}.pdf")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"
    r = admin.get("/reports/portfolio.pdf")
    assert r.status_code == 200 and r.data[:4] == b"%PDF"
    r = admin.get("/reports/register.xlsx")
    assert r.status_code == 200 and r.data[:2] == b"PK"
    assert b"Risk ID" in admin.get("/reports/register.csv").data


def test_full_vendor_lifecycle(admin):
    # onboard
    r = admin.post("/vendors/new", data={"name": "Acme Test Co", "service_type": "Cloud / SaaS", "status": "Onboarding"})
    assert r.status_code == 302
    v = Vendor.query.filter_by(name="Acme Test Co").first()
    # BIA
    admin.post(f"/vendors/{v.id}/bia", data={"data_types": ["pii", "financial"], "data_volume": 4, "access_level": 3,
                                              "confidentiality_impact": 5, "integrity_impact": 4, "availability_impact": 3,
                                              "financial_impact": 4, "operational_impact": 3, "regulatory_impact": 5,
                                              "reputational_impact": 4, "substitutability": 3, "rto_hours": 24})
    assert v.inherent_risk > 40 and v.tier in (1, 2)
    # assessment created and completed via vendor portal
    admin.post(f"/vendors/{v.id}/assessments/new", data={"title": "Due diligence"})
    a = Assessment.query.filter_by(vendor_id=v.id).first()
    form = {"action": "submit", "respondent": "Jane Vendor"}
    for i, c in enumerate(CONTROLS):
        form[f"answer_{c['id']}"] = "yes" if i % 3 else "no"
        form[f"evidence_{c['id']}"] = "doc"
    anon = admin.application.test_client()
    resp = anon.post(f"/portal/{a.access_token}", data=form)
    assert resp.status_code == 200 and b"Thank you" in resp.data
    assert a.status == "Submitted"
    assert v.control_effectiveness is not None and v.residual_risk < v.inherent_risk
    risks = Risk.query.filter_by(vendor_id=v.id).all()
    assert len(risks) == len([c for i, c in enumerate(CONTROLS) if i % 3 == 0])
    # portal link no longer accepts edits
    assert b"Thank you" in anon.get(f"/portal/{a.access_token}").data
    # analyst review with override
    admin.post(f"/assessments/{a.id}/review", data={f"override_{CONTROLS[1]['id']}": "no", "reviewer_notes": "ok"})
    assert a.status == "Reviewed"
    assert len(Risk.query.filter_by(vendor_id=v.id).all()) == len(risks) + 1
    # risk acceptance requires justification
    rk = risks[0]
    admin.post(f"/risks/{rk.id}/edit", data={"title": rk.title, "likelihood": 2, "impact": 2, "treatment": "Accept",
                                             "status": "Accepted"})
    assert db.session.get(Risk, rk.id).status != "Accepted"
    admin.post(f"/risks/{rk.id}/edit", data={"title": rk.title, "likelihood": 2, "impact": 2, "treatment": "Accept",
                                             "status": "Accepted", "acceptance_justification": "Compensating controls"})
    assert db.session.get(Risk, rk.id).status == "Accepted"
    # FAIR
    resp = admin.post(f"/quant/new/{v.id}", data={})
    assert resp.status_code == 302 and v.quant_analyses
    # monitoring scan
    assert admin.post("/monitoring/scan", data={"vendor_id": v.id}).status_code == 302
    assert v.ratings


def test_viewer_is_read_only(viewer):
    assert viewer.get("/vendors/").status_code == 200
    assert viewer.get("/vendors/new").status_code == 403
    assert viewer.post("/monitoring/scan").status_code == 403
    assert viewer.get("/admin/users").status_code == 403
    v = Vendor.query.first()
    assert viewer.post(f"/vendors/{v.id}/delete").status_code == 403
