"""
Risk scoring engine.

Methodology (documented in docs/METHODOLOGY.md):

1. Inherent risk (0-100) comes from the Business Impact Assessment: data
   exposure, level of access to our environment, business impact (CIA,
   financial, operational, regulatory, reputational) and service criticality.
2. Control effectiveness (0-100%) comes from the latest completed security
   assessment: weighted average of control answers (yes=1, partial=0.5, no=0;
   N/A excluded). A "yes" without supporting evidence receives an assurance
   discount (0.85) until evidence is supplied.
3. Residual risk = inherent x (1 - 0.85 x effectiveness) + monitoring uplift.
   Controls never remove more than 85% of inherent risk; unacknowledged
   monitoring alerts and a weak outside-in security rating increase it.
4. Vendor tier (1-4) is driven by inherent risk and drives reassessment
   frequency (Tier 1: 6 months, Tier 2: 12, Tier 3: 24, Tier 4: 36).
"""
import math
from datetime import date, datetime, timedelta

from ..extensions import db
from ..models import utcnow
from ..models import MitigationAction, Risk, log_action, review_interval
from .control_library import (ANSWER_SCORES, CONTROLS, CONTROLS_BY_ID, DOMAIN_RISK_CATEGORY, DOMAINS,
                              FRAMEWORKS)

UNEVIDENCED_YES = 0.85
MAX_CONTROL_REDUCTION = 0.85

RATING_BANDS = [(70, "Critical"), (50, "High"), (30, "Medium"), (0, "Low")]
RATING_COLOURS = {"Critical": "#b91c1c", "High": "#ea580c", "Medium": "#ca8a04", "Low": "#16a34a", None: "#64748b"}
TIER_LABELS = {1: "Tier 1 - Critical", 2: "Tier 2 - High", 3: "Tier 3 - Moderate", 4: "Tier 4 - Low"}
MONITORING_UPLIFT = {"Critical": 10, "High": 5, "Medium": 2, "Low": 0.5, "Info": 0}
TREATMENT_SLA_DAYS = {"Critical": 30, "High": 60, "Medium": 90, "Low": 180}


def rating_for(score):
    if score is None:
        return None
    for threshold, label in RATING_BANDS:
        if score >= threshold:
            return label
    return "Low"


def matrix_level(score):
    """Level for a 5x5 likelihood x impact score (1-25)."""
    if score >= 20:
        return "Critical"
    if score >= 12:
        return "High"
    if score >= 5:
        return "Medium"
    return "Low"


# --------------------------------------------------------------------------- BIA / inherent risk
def _rto_factor(hours):
    if hours is None:
        return 0.5
    if hours <= 4:
        return 1.0
    if hours <= 24:
        return 0.75
    if hours <= 72:
        return 0.5
    if hours <= 168:
        return 0.25
    return 0.0


def compute_inherent_risk(bia):
    """Return (score 0-100, breakdown dict) for a BusinessImpact record."""
    if bia is None:
        return None, {}
    from ..models import BusinessImpact

    sens_map = {k: w for k, _, w in BusinessImpact.DATA_TYPES}
    types = bia.data_types or []
    max_sens = max([sens_map.get(t, 0) for t in types], default=0)
    breadth = min(len([t for t in types if sens_map.get(t, 0) > 0]), 4) / 4
    data_exposure = (max_sens / 5) * 0.5 + ((bia.data_volume or 0) / 5) * 0.35 + breadth * 0.15
    if max_sens == 0:
        data_exposure *= 0.3

    access = (bia.access_level or 0) / 4

    dims = [bia.confidentiality_impact, bia.integrity_impact, bia.availability_impact, bia.financial_impact,
            bia.operational_impact, bia.regulatory_impact, bia.reputational_impact]
    dims = [d or 1 for d in dims]
    # Blend mean and max so that one severe impact is not averaged away.
    business = (0.6 * (sum(dims) / len(dims) - 1) / 4) + (0.4 * (max(dims) - 1) / 4)

    criticality = (0.5 * ((bia.substitutability or 3) - 1) / 4
                   + 0.3 * _rto_factor(bia.rto_hours)
                   + 0.2 * (1 if bia.supports_critical_function else 0))

    parts = {
        "Data exposure": round(100 * data_exposure, 1),
        "Access to environment": round(100 * access, 1),
        "Business impact": round(100 * business, 1),
        "Service criticality": round(100 * criticality, 1),
    }
    score = 100 * (0.30 * data_exposure + 0.20 * access + 0.30 * business + 0.20 * criticality)
    return round(min(max(score, 0), 100), 1), parts


def tier_for(inherent, bia):
    if inherent is None:
        return None
    if inherent >= 65:
        tier = 1
    elif inherent >= 45:
        tier = 2
    elif inherent >= 25:
        tier = 3
    else:
        tier = 4
    if bia is not None and bia.supports_critical_function:
        tier = min(tier, 2)
    return tier


def impact_level(bia, domain=None):
    """Map BIA to a 1-5 impact level for risks in a given control domain."""
    if bia is None:
        return 3
    overall = max(1, min(5, math.ceil((bia.impact_score or 50) / 20)))
    c, i, a = bia.confidentiality_impact or 1, bia.integrity_impact or 1, bia.availability_impact or 1
    reg, op = bia.regulatory_impact or 1, bia.operational_impact or 1
    if domain in ("DAT", "IAM", "HR", "TPM"):
        dim = max(c, reg)
    elif domain in ("BCP",):
        dim = max(a, op)
    elif domain in ("SDL", "VUL", "NET", "LOG", "IR"):
        dim = max(c, i, a)
    else:
        dim = max(reg, round((c + i + a) / 3))
    return max(1, min(5, round((dim + overall) / 2)))


# --------------------------------------------------------------------------- assessment scoring
def response_value(resp):
    if resp is None or resp.answer in (None, "", "na"):
        return None
    value = ANSWER_SCORES.get(resp.answer)
    if value is None:
        return None
    if resp.answer == "yes" and not (resp.evidence or "").strip() and not resp.verified:
        value *= UNEVIDENCED_YES
    return value


def score_assessment(assessment):
    """Compute and store domain, framework and overall control effectiveness."""
    rmap = assessment.response_map()
    dom_num, dom_den = {}, {}
    fw_num, fw_den = {}, {}
    num = den = 0.0
    answered = 0
    for c in CONTROLS:
        resp = rmap.get(c["id"])
        if resp is not None and resp.answer:
            answered += 1
        v = response_value(resp)
        if v is None:
            continue
        w = c["weight"]
        num += v * w
        den += w
        dom_num[c["domain"]] = dom_num.get(c["domain"], 0) + v * w
        dom_den[c["domain"]] = dom_den.get(c["domain"], 0) + w
        for fw in c["mappings"]:
            fw_num[fw] = fw_num.get(fw, 0) + v * w
            fw_den[fw] = fw_den.get(fw, 0) + w

    assessment.answered = answered
    assessment.control_effectiveness = round(100 * num / den, 1) if den else None
    assessment.domain_scores = {d: round(100 * dom_num[d] / dom_den[d], 1) for d in DOMAINS if dom_den.get(d)}
    assessment.framework_scores = {f: round(100 * fw_num[f] / fw_den[f], 1) for f in FRAMEWORKS if fw_den.get(f)}
    return assessment.control_effectiveness


def assessment_gaps(assessment):
    rmap = assessment.response_map()
    gaps = []
    for c in CONTROLS:
        r = rmap.get(c["id"])
        if r is not None and r.answer in ("no", "partial"):
            gaps.append((c, r))
    gaps.sort(key=lambda cr: (cr[1].answer != "no", -cr[0]["weight"]))
    return gaps


# --------------------------------------------------------------------------- risk generation
def generate_risks_from_assessment(assessment, owner=None):
    """Create/update register entries for every control gap; close risks for remediated controls."""
    vendor = assessment.vendor
    bia = vendor.bia
    rmap = assessment.response_map()
    existing = {r.control_id: r for r in vendor.risks if r.control_id and r.status != "Closed"}
    created = updated = closed = 0
    today = date.today()

    for c in CONTROLS:
        resp = rmap.get(c["id"])
        risk = existing.get(c["id"])
        if resp is None or resp.answer in (None, "", "na"):
            continue
        if resp.answer == "yes":
            if risk is not None and risk.source == "Assessment":
                risk.status = "Closed"
                risk.closed_at = utcnow()
                risk.description = (risk.description or "") + \
                    f"\n\n[Auto-closed] Control {c['id']} reported as implemented in assessment '{assessment.title}'."
                closed += 1
            continue

        likelihood = c["likelihood_if_missing"] - (1 if resp.answer == "partial" else 0)
        if resp.answer == "no" and c["weight"] == 3:
            likelihood += 1
        likelihood = max(1, min(5, likelihood))
        impact = impact_level(bia, c["domain"])
        level = matrix_level(likelihood * impact)
        status_word = "not implemented" if resp.answer == "no" else "only partially implemented"
        description = (f"Control {c['id']} ({DOMAINS[c['domain']]}) is {status_word} at {vendor.name}.\n"
                       f"Question: {c['question']}")
        if resp.comment:
            description += f"\nVendor comment: {resp.comment}"

        if risk is None:
            risk = Risk(vendor=vendor, assessment_id=assessment.id, control_id=c["id"], title=c["risk_title"],
                        category=DOMAIN_RISK_CATEGORY[c["domain"]], source="Assessment",
                        owner=owner or vendor.business_owner, treatment="Mitigate", status="Open")
            db.session.add(risk)
            risk.actions.append(MitigationAction(
                title=c["recommendation"][:200], description=c["recommendation"],
                owner=vendor.contact_name or "Vendor", status="Not Started",
                due_date=today + timedelta(days=TREATMENT_SLA_DAYS[level])))
            created += 1
        else:
            updated += 1
        risk.assessment_id = assessment.id
        risk.description = description
        risk.likelihood = likelihood
        risk.impact = impact
        if not risk.due_date or risk.status == "Open":
            risk.due_date = today + timedelta(days=TREATMENT_SLA_DAYS[level])

    log_action("generate_risks", "Assessment", assessment.id,
               f"created={created} updated={updated} closed={closed}")
    return created, updated, closed


# --------------------------------------------------------------------------- vendor roll-up
def monitoring_uplift(vendor):
    uplift = 0.0
    for e in vendor.events:
        if not e.acknowledged:
            uplift += MONITORING_UPLIFT.get(e.severity, 0)
    uplift = min(uplift, 20)
    if vendor.external_rating is not None:
        if vendor.external_rating < 50:
            uplift += 8
        elif vendor.external_rating < 65:
            uplift += 4
    return uplift


def recalculate_vendor(vendor):
    """Recompute and cache inherent risk, tier, control effectiveness, residual risk and review date."""
    bia = vendor.bia
    inherent, _ = compute_inherent_risk(bia)
    if bia is not None:
        bia.impact_score = inherent
    vendor.inherent_risk = inherent
    vendor.tier = tier_for(inherent, bia)

    latest = vendor.latest_assessment
    if latest is not None:
        if latest.control_effectiveness is None:
            score_assessment(latest)
        vendor.control_effectiveness = latest.control_effectiveness
        vendor.last_assessed = (latest.submitted_at or latest.created_at).date()
    else:
        vendor.control_effectiveness = None

    if inherent is None:
        vendor.residual_risk = None
        vendor.risk_rating = None
    else:
        ce = (vendor.control_effectiveness or 0) / 100
        residual = inherent * (1 - MAX_CONTROL_REDUCTION * ce) + monitoring_uplift(vendor)
        vendor.residual_risk = round(min(max(residual, 0), 100), 1)
        vendor.risk_rating = rating_for(vendor.residual_risk)

    if vendor.last_assessed:
        vendor.next_review_date = vendor.last_assessed + review_interval(vendor.tier)
    elif vendor.next_review_date is None:
        vendor.next_review_date = (vendor.created_at or utcnow()).date() + timedelta(days=30)
    return vendor


def risk_matrix(risks, residual=False):
    """5x5 matrix counts: matrix[impact-1][likelihood-1]."""
    m = [[0] * 5 for _ in range(5)]
    for r in risks:
        l = (r.residual_likelihood or r.likelihood) if residual else r.likelihood
        i = (r.residual_impact or r.impact) if residual else r.impact
        if l and i:
            m[i - 1][l - 1] += 1
    return m


def control_for(control_id):
    return CONTROLS_BY_ID.get(control_id)
