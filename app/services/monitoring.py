"""
Continuous monitoring engine.

Two kinds of signal are produced:

1. Internal, data-driven checks (always real): certificate expiry, contract
   expiry, overdue reassessments, overdue mitigation actions and weak control
   effectiveness for critical-tier vendors.

2. External threat-intelligence signals. In production these would come from
   security-ratings providers, breach-notification feeds, CVE/KEV feeds and
   dark-web monitoring APIs. This build ships a deterministic *simulated*
   provider (`SimulatedIntelFeed`) so the platform is fully functional offline.
   Replace it with a class exposing the same `collect(vendor)` method to plug
   in a real feed.
"""
import hashlib
import random
from datetime import date, datetime, timedelta

from ..extensions import db
from ..models import MonitoringEvent, SecurityRating, log_action
from .scoring import recalculate_vendor

RATING_FACTORS = ["Patching cadence", "Network security", "TLS / certificate hygiene", "DNS & email security",
                  "Endpoint security", "IP reputation", "Leaked credentials", "Application security"]


def _add_event(vendor, fingerprint, **kw):
    """Insert an event unless an event with the same fingerprint already exists for the vendor."""
    exists = MonitoringEvent.query.filter_by(vendor_id=vendor.id, fingerprint=fingerprint).first()
    if exists:
        return None
    ev = MonitoringEvent(vendor=vendor, fingerprint=fingerprint, **kw)
    db.session.add(ev)
    return ev


# --------------------------------------------------------------------------- internal checks
def internal_checks(vendor, today=None):
    today = today or date.today()
    new = []
    for cert in vendor.certifications:
        if not cert.expires_on:
            continue
        days = (cert.expires_on - today).days
        if days < 0:
            ev = _add_event(vendor, f"cert-expired-{cert.id}-{cert.expires_on}", event_type="Certification Expiry",
                            severity="High", source="Certification register",
                            title=f"{cert.name} certification expired",
                            description=f"{cert.name} expired on {cert.expires_on:%d %b %Y}. Request renewed certificate or bridge letter.")
        elif days <= 60:
            ev = _add_event(vendor, f"cert-expiring-{cert.id}-{cert.expires_on}", event_type="Certification Expiry",
                            severity="Medium", source="Certification register",
                            title=f"{cert.name} certification expires in {days} days",
                            description=f"{cert.name} expires on {cert.expires_on:%d %b %Y}.")
        else:
            ev = None
        if ev:
            new.append(ev)

    if vendor.contract_end and vendor.status != "Offboarded":
        days = (vendor.contract_end - today).days
        if 0 <= days <= 90:
            ev = _add_event(vendor, f"contract-{vendor.contract_end}", event_type="Contract Expiry", severity="Low",
                            source="Contract register", title=f"Contract expires in {days} days",
                            description="Plan renewal decision: reassess security posture before renewing, or initiate offboarding (data return/deletion).")
            if ev:
                new.append(ev)

    if vendor.next_review_date and vendor.next_review_date < today and vendor.status != "Offboarded":
        sev = "High" if vendor.tier == 1 else "Medium"
        ev = _add_event(vendor, f"review-overdue-{vendor.next_review_date}", event_type="Review Overdue", severity=sev,
                        source="Assessment schedule", title="Periodic security reassessment overdue",
                        description=f"Reassessment was due on {vendor.next_review_date:%d %b %Y} (Tier {vendor.tier} cadence).")
        if ev:
            new.append(ev)

    overdue = [(r, a) for r in vendor.risks for a in r.actions if a.overdue]
    if overdue:
        serious = any(r.level in ("Critical", "High") for r, _ in overdue)
        oldest = min(a.due_date for _, a in overdue)
        key = "-".join(str(a.id) for _, a in sorted(overdue, key=lambda x: x[1].id))
        ev = _add_event(vendor, f"actions-overdue-{hashlib.sha1(key.encode()).hexdigest()[:12]}",
                        event_type="Mitigation Overdue", severity="High" if serious else "Medium",
                        source="Risk register", title=f"{len(overdue)} mitigation action(s) overdue",
                        description=f"Oldest action was due {oldest:%d %b %Y}. Escalate with the vendor and the risk owner: "
                                    + "; ".join(a.title[:60] for _, a in overdue[:3]) + ("..." if len(overdue) > 3 else ""))
        if ev:
            new.append(ev)

    if vendor.tier == 1 and vendor.control_effectiveness is not None and vendor.control_effectiveness < 60:
        ev = _add_event(vendor, f"weak-controls-{vendor.last_assessed}", event_type="Security Rating Drop",
                        severity="High", source="Assessment results",
                        title="Critical vendor with weak control effectiveness",
                        description=f"Control effectiveness is {vendor.control_effectiveness:.0f}% for a Tier 1 vendor (target >= 75%).")
        if ev:
            new.append(ev)
    return new


# --------------------------------------------------------------------------- external (simulated)
class SimulatedIntelFeed:
    """Deterministic-per-day simulated outside-in intelligence provider."""

    name = "Simulated Threat Intel Feed"

    def __init__(self, today=None):
        self.today = today or date.today()

    def _rng(self, vendor, salt=""):
        seed = hashlib.sha256(f"{vendor.id}-{vendor.name}-{self.today}-{salt}".encode()).hexdigest()
        return random.Random(int(seed[:16], 16))

    def rating(self, vendor):
        rng = self._rng(vendor, "rating")
        base = 45 + (vendor.control_effectiveness or 50) * 0.45
        prev = vendor.ratings[-1].score if vendor.ratings else base
        score = round(0.6 * prev + 0.4 * base + rng.gauss(0, 4))
        score = max(5, min(99, score))
        factors = {f: max(0, min(100, round(score + rng.gauss(0, 10)))) for f in RATING_FACTORS}
        return score, factors

    def incidents(self, vendor):
        rng = self._rng(vendor, "events")
        weakness = 1 - (vendor.control_effectiveness or 50) / 100
        found = []
        if rng.random() < 0.04 + 0.10 * weakness:
            cve = f"CVE-{self.today.year}-{rng.randint(10000, 59999)}"
            found.append(dict(event_type="Vulnerability Disclosure", severity=rng.choice(["Critical", "High", "High", "Medium"]),
                              title=f"Exploitable vulnerability {cve} on vendor-exposed asset",
                              description=f"{cve} detected on an internet-facing asset attributed to {vendor.domain or vendor.name}. "
                                          "Request remediation timeline and confirmation of exposure.",
                              fingerprint=f"vuln-{cve}"))
        if rng.random() < 0.02 + 0.06 * weakness:
            n = rng.randint(3, 250)
            found.append(dict(event_type="Dark Web Exposure", severity="High" if n > 50 else "Medium",
                              title=f"{n} employee credentials found in breach dump",
                              description=f"{n} credentials for {vendor.domain or vendor.name} identified in a newly published combo list. "
                                          "Confirm forced password resets and MFA coverage.",
                              fingerprint=f"darkweb-{self.today}"))
        if rng.random() < 0.01 + 0.03 * weakness:
            found.append(dict(event_type="Data Breach Report", severity="Critical",
                              title=f"Public report of security incident at {vendor.name}",
                              description="Media / regulator notification indicates a security incident. Invoke vendor incident procedure: "
                                          "request incident details, confirm whether our data is affected, assess GDPR Art. 33 obligations.",
                              fingerprint=f"breach-{self.today}"))
        return found

    def collect(self, vendor):
        return self.rating(vendor), self.incidents(vendor)


def run_scan(vendors, feed=None, today=None):
    """Run internal + external monitoring for the given vendors. Returns list of new events."""
    today = today or date.today()
    feed = feed or SimulatedIntelFeed(today)
    new_events = []
    for v in vendors:
        if v.status == "Offboarded":
            continue
        (score, factors), incidents = feed.collect(v)
        prev = v.ratings[-1].score if v.ratings else None
        if not v.ratings or v.ratings[-1].recorded_on != today:
            db.session.add(SecurityRating(vendor=v, recorded_on=today, score=score, factors=factors))
            v.external_rating = score
            if prev is not None and prev - score >= 7:
                ev = _add_event(v, f"rating-drop-{today}", event_type="Security Rating Drop",
                                severity="High" if score < 60 else "Medium", source=feed.name,
                                title=f"Security rating dropped {prev} -> {score}",
                                description="Outside-in security rating fell significantly. Weakest factors: " +
                                            ", ".join(sorted(factors, key=factors.get)[:3]) + ".")
                if ev:
                    new_events.append(ev)
        for inc in incidents:
            fp = inc.pop("fingerprint")
            ev = _add_event(v, fp, source=feed.name, **inc)
            if ev:
                new_events.append(ev)
        db.session.flush()
        new_events.extend(internal_checks(v, today))
        recalculate_vendor(v)
    log_action("monitoring_scan", "Vendor", None, f"vendors={len(vendors)} new_events={len(new_events)}")
    return new_events
