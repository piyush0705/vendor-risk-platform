# VendorShield: Third-Party Vendor Cybersecurity Risk Assessment System

![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)
![Flask](https://img.shields.io/badge/flask-3.x-black)
![Tests](https://img.shields.io/badge/tests-18%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-green)
![Frameworks](https://img.shields.io/badge/mapped%20to-ISO%2027001%20%C2%B7%20NIST%20CSF%202.0%20%C2%B7%20SOC%202%20%C2%B7%20GDPR%20%C2%B7%20NIS2-0f2747)

A working **Third-Party Risk Management (TPRM)** platform for identifying, assessing, quantifying, treating
and continuously monitoring the cybersecurity risk that suppliers bring to an organisation. It follows the
supplier-risk lifecycle used by GRC teams in regulated sectors (financial services, healthcare, critical
infrastructure) and maps every control to **ISO/IEC 27001:2022, NIST CSF 2.0, SOC 2, EU GDPR and EU NIS2**.

![Dashboard](docs/screenshots/dashboard.png)

## The risk lifecycle it implements

```mermaid
flowchart LR
    A[Onboard vendor] --> B[Business Impact<br/>Assessment]
    B -->|inherent risk + tier| C[Security questionnaire<br/>internal or vendor portal]
    C --> D[Analyst review<br/>evidence verification]
    D -->|control effectiveness| E[Residual risk<br/>& rating]
    D -->|each control gap| F[Risk register<br/>+ remediation actions]
    E --> G[FAIR Monte Carlo<br/>EUR loss exposure, ROSI]
    F --> H[Treatment<br/>mitigate / accept / transfer]
    E --> I[Continuous monitoring<br/>alerts feed back into score]
    I --> E
    H --> J[Board & vendor reports<br/>PDF / Excel / audit trail]
    G --> J
    I -->|reassessment due by tier| C
```

## What it covers

| Competency | Where in the platform |
|---|---|
| 1. Cybersecurity risk assessment | 37-control vendor security questionnaire in 12 domains; internal completion or a secure **vendor self-service portal** (tokenised link, no account needed); analyst evidence verification and answer override |
| 2. Governance, Risk & Compliance | Role-based access (admin / analyst / viewer), immutable **audit trail**, risk-acceptance justification enforced, documented review cadence per tier |
| 3. Vendor & supply-chain risk | Vendor inventory, tiering, fourth-party (sub-processor) controls, contract tracking, concentration risk |
| 4. Controls & frameworks | Control library with mappings to ISO 27001 Annex A, NIST CSF 2.0, SOC 2 TSC, GDPR articles, NIS2 Art. 21(2); per-vendor framework alignment scores |
| 5. Risk scoring & quantitative analysis | Inherent → control effectiveness → residual scoring model; 5×5 likelihood/impact matrix; **FAIR Monte Carlo** simulation (ALE, P90/P95, loss exceedance curve) |
| 6. Business impact assessment | BIA covering data sensitivity/volume, access level, CIA + financial/operational/regulatory/reputational impact, RTO, substitutability, critical-function flag (DORA/NIS2) |
| 7. Mitigation & continuous monitoring | Auto-generated risks + remediation actions for each control gap with SLA due dates; automatic closure when a later assessment shows the control in place; monitoring engine for certificate/contract expiry, overdue reviews/actions, security-rating drops, CVE exposure, credential leaks, breach reports |
| 8. Reporting & decision-making | Executive dashboard, **board portfolio PDF**, per-vendor PDF report with recommendation, Excel/CSV risk register, **ROSI** (return on security investment) for proposed controls, risk-appetite exceedance probability |


## Screenshots

| | |
|---|---|
| **Assessment results:** domain radar, framework alignment, control gaps<br>![](docs/screenshots/assessment-results.png) | **FAIR quantitative analysis:** loss exceedance curve, ROSI<br>![](docs/screenshots/fair-analysis.png) |
| **Risk register:** inherent vs residual heat maps<br>![](docs/screenshots/risk-register.png) | **Vendor inventory:** ranked by residual risk<br>![](docs/screenshots/vendors.png) |
| **Business Impact Assessment**<br>![](docs/screenshots/bia.png) | **Vendor self-service questionnaire portal**<br>![](docs/screenshots/vendor-portal.png) |
| **Continuous monitoring**<br>![](docs/screenshots/monitoring.png) | **Control library & framework mapping**<br>![](docs/screenshots/frameworks.png) |

## Quick start

**Requirements:** Python 3.10 or newer (tested on 3.10, 3.11, 3.12, 3.13). Windows users: tick
*"Add Python to PATH"* in the installer. No internet is needed after the dependencies are installed, because all
front-end assets are bundled.

**Windows:** double-click `start.bat`

**macOS / Linux:**

```bash
cd vendor-risk-platform
./start.sh
```

The script creates a virtual environment, installs every dependency from `requirements.txt`, loads the demo
data on first run, starts the server and opens your browser. Run `start.bat --reset` or `./start.sh --reset` to reload the demo data.

**Docker (alternative):**

```bash
docker build -t vendorshield .
docker run -p 5000:5000 vendorshield
```

**Manual install:**

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt        # Windows: .venv\Scripts\pip install -r requirements.txt
.venv/bin/python run.py                          # Windows: .venv\Scripts\python run.py
```

Open **http://127.0.0.1:5000** and sign in:

| Username | Password | Role |
|---|---|---|
| admin | Admin@123 | Full access + users & audit trail |
| analyst | Analyst@123 | Create / edit assessments, risks, vendors |
| viewer | Viewer@123 | Read-only (e.g. auditor, executive) |

### Useful commands

```bash
.venv/bin/flask --app run seed          # reset DB and reload demo data
.venv/bin/flask --app run monitor       # run a monitoring scan (schedule daily with cron)
.venv/bin/flask --app run create-user jdoe 'S3cure!pass' --role analyst --name "Jane Doe"
.venv/bin/python -m pytest -q           # run the test suite (18 tests, also run by GitHub Actions on 3.10-3.13)
```

Environment variables: `SECRET_KEY`, `DATABASE_URL` (any SQLAlchemy URL, e.g. PostgreSQL), `ORG_NAME`,
`FAIR_ITERATIONS`, `PORT`, `HOST`, `FLASK_DEBUG`.

## Suggested demo walkthrough

1. **Dashboard**: portfolio KPIs, rating/tier distribution, heat map, top-10 residual risk, domain maturity radar.
2. **Vendor Inventory → Onboard vendor**: create a supplier, then complete the **BIA**. The inherent risk score and tier are calculated immediately.
3. On the vendor's **Assessments** tab, start an assessment and open the **secure portal link** in a private window. Answer as the vendor and submit.
4. Back as analyst: review the results (domain radar, framework alignment, control gaps), verify evidence, override an answer, **Complete review**. Risks and remediation actions appear in the **Risk Register**.
5. Treat a risk: add actions, set residual likelihood/impact, try accepting it without a justification (blocked).
6. **Quantitative (FAIR)**: run a Monte Carlo analysis. Inputs are pre-filled from the BIA. Review the loss exceedance curve, risk-appetite probability and ROSI recommendation.
7. **Continuous Monitoring → Run scan**: new alerts; acknowledge one and raise it as a risk; see residual risk respond.
8. **Reports**: download the board PDF, a vendor PDF and the Excel register. **Audit Trail** shows every action.

## Architecture

```
run.py / config.py / seed.py
app/
  __init__.py            app factory, CLI commands, template filters
  models.py              SQLAlchemy data model (vendors, BIA, assessments, risks, actions, monitoring, FAIR, audit)
  services/
    control_library.py   37 controls, 12 domains, 5 framework mappings
    scoring.py           inherent/residual scoring, tiering, assessment scoring, risk generation
    quant.py             FAIR Monte Carlo engine (NumPy, PERT + Poisson)
    monitoring.py        internal checks + pluggable external intel feed
    reporting.py         PDF (ReportLab) and Excel (openpyxl) reports
  routes/                Flask blueprints: auth, dashboard, vendors, assessments (+portal), risks, quant,
                         monitoring, reports, frameworks, admin
  templates/, static/    Bootstrap 5 UI, Chart.js visualisations (bundled locally)
tests/                   pytest: scoring maths, FAIR properties, monitoring, end-to-end workflows, RBAC
docs/METHODOLOGY.md      the risk methodology in full
```

Stack: Python, Flask, SQLAlchemy (SQLite by default), Flask-Login, Flask-WTF (CSRF), NumPy, ReportLab, openpyxl,
Bootstrap 5, Chart.js.

Security features: hashed passwords (Werkzeug PBKDF2/scrypt), CSRF protection on every form, role-based authorisation
on every write route, open-redirect-safe login, unguessable 192-bit portal tokens that stop working on submission,
audit logging of logins, failed logins, changes and exports.

## Limitations & honest notes

* **External threat intelligence is simulated.** Security ratings, CVE exposure, dark-web credential leaks and breach
  reports come from `SimulatedIntelFeed` (deterministic per vendor per day) so the platform runs offline. Internal
  monitoring checks (expiries, overdue reviews/actions, weak controls) use real register data. A real feed (a
  security-ratings API, CISA KEV, HaveIBeenPwned for domains) can be added by implementing `collect(vendor)`.
* Vendor names in the demo data are fictional.
* Scoring weights are documented, transparent defaults. In a real deployment they would be calibrated to the
  organisation's risk appetite statement and approved by the risk committee.
* For production: run behind a WSGI server (e.g. `gunicorn "app:create_app()"`), use PostgreSQL, set a strong
  `SECRET_KEY`, add SSO/MFA and email delivery of portal links.

## Author

**[piyush0705](https://github.com/piyush0705)**. Built as a portfolio project demonstrating cybersecurity risk management, GRC and
third-party/supply-chain risk practice. Licensed under the MIT License.
