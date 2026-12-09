"""
FAIR-style quantitative cyber risk analysis (Monte Carlo simulation).

Implements a simplified Factor Analysis of Information Risk (FAIR) model:

    Loss Event Frequency (LEF) = Threat Event Frequency (TEF) x Vulnerability
    Annual Loss = sum over loss events of (Primary Loss + Secondary Loss)

Each uncertain input is estimated as (minimum, most likely, maximum) and
sampled from a modified PERT (beta) distribution. Loss event counts are
sampled from a Poisson distribution with rate LEF. The result is a
distribution of Annualised Loss Exposure (ALE) from which we derive
percentiles, a loss exceedance curve and - when a proposed control is
described - the return on security investment (ROSI).
"""
import numpy as np


def pert(rng, low, mode, high, size, lamb=4.0):
    low, mode, high = float(low), float(mode), float(high)
    if high <= low:
        return np.full(size, low)
    mode = min(max(mode, low), high)
    alpha = 1 + lamb * (mode - low) / (high - low)
    beta = 1 + lamb * (high - mode) / (high - low)
    return low + rng.beta(alpha, beta, size) * (high - low)


def _simulate_ale(rng, p, iterations, vuln_multiplier=1.0):
    tef = pert(rng, p["tef_min"], p["tef_ml"], p["tef_max"], iterations)
    vuln = pert(rng, p["vuln_min"], p["vuln_ml"], p["vuln_max"], iterations) / 100.0
    vuln = np.clip(vuln * vuln_multiplier, 0, 1)
    lef = tef * vuln
    events = rng.poisson(lef)
    max_events = int(events.max()) if events.size else 0
    ale = np.zeros(iterations)
    if max_events == 0:
        return ale, lef
    # Vectorised: draw losses for the maximum number of events and mask unused ones.
    shape = (iterations, max_events)
    primary = pert(rng, p["pl_min"], p["pl_ml"], p["pl_max"], shape)
    sec_occurs = rng.random(shape) < (p["sl_prob"] / 100.0)
    secondary = pert(rng, p["sl_min"], p["sl_ml"], p["sl_max"], shape) * sec_occurs
    mask = np.arange(max_events)[None, :] < events[:, None]
    ale = ((primary + secondary) * mask).sum(axis=1)
    return ale, lef


def _summary(ale):
    pct = np.percentile(ale, [10, 50, 90, 95, 99])
    return {
        "mean": float(ale.mean()),
        "p10": float(pct[0]),
        "p50": float(pct[1]),
        "p90": float(pct[2]),
        "p95": float(pct[3]),
        "p99": float(pct[4]),
        "max": float(ale.max()),
        "prob_any_loss": float((ale > 0).mean()),
    }


def _exceedance(ale, points=40):
    hi = float(np.percentile(ale, 99.5)) or 1.0
    xs = np.linspace(0, hi, points)
    return [{"x": float(x), "p": float((ale > x).mean())} for x in xs]


def _histogram(ale, bins=30):
    positive = ale[ale > 0]
    if positive.size == 0:
        return {"labels": [], "counts": [], "zero_share": 1.0}
    hi = float(np.percentile(positive, 99))
    counts, edges = np.histogram(np.clip(positive, 0, hi), bins=bins)
    labels = [float((edges[i] + edges[i + 1]) / 2) for i in range(len(counts))]
    return {"labels": labels, "counts": counts.tolist(), "zero_share": float((ale == 0).mean())}


def validate_inputs(p):
    errors = []
    for prefix, label in (("tef", "Threat event frequency"), ("vuln", "Vulnerability"),
                          ("pl", "Primary loss"), ("sl", "Secondary loss")):
        lo, ml, hi = p[f"{prefix}_min"], p[f"{prefix}_ml"], p[f"{prefix}_max"]
        if min(lo, ml, hi) < 0:
            errors.append(f"{label}: values must be non-negative.")
        if not (lo <= ml <= hi):
            errors.append(f"{label}: require minimum <= most likely <= maximum.")
    for k in ("vuln_min", "vuln_ml", "vuln_max", "sl_prob", "control_reduction"):
        if not 0 <= p.get(k, 0) <= 100:
            errors.append(f"{k.replace('_', ' ')} must be between 0 and 100%.")
    return errors


def run_fair(p, iterations=20000, seed=None):
    """Run the simulation. `p` is a dict of floats (see FIELDS)."""
    rng = np.random.default_rng(seed)
    ale, lef = _simulate_ale(rng, p, iterations)
    result = {
        "iterations": iterations,
        "lef_mean": float(lef.mean()),
        "summary": _summary(ale),
        "exceedance": _exceedance(ale),
        "histogram": _histogram(ale),
    }
    appetite = p.get("risk_appetite") or 0
    if appetite > 0:
        result["prob_exceed_appetite"] = float((ale > appetite).mean())

    reduction = p.get("control_reduction") or 0
    if reduction > 0:
        rng2 = np.random.default_rng(None if seed is None else seed + 1)
        ale_c, _ = _simulate_ale(rng2, p, iterations, vuln_multiplier=1 - reduction / 100.0)
        cost = p.get("control_cost") or 0
        benefit = result["summary"]["mean"] - float(ale_c.mean())
        result["with_control"] = {
            "summary": _summary(ale_c),
            "exceedance": _exceedance(ale_c),
            "risk_reduction": benefit,
            "control_cost": cost,
            "rosi": (benefit - cost) / cost if cost > 0 else None,
        }
        if appetite > 0:
            result["with_control"]["prob_exceed_appetite"] = float((ale_c > appetite).mean())
    return result


FIELDS = [
    # name, label, default, help
    ("tef_min", "Threat event frequency - min (per year)", 0.5, "How often a threat actor attempts to act against the asset."),
    ("tef_ml", "Threat event frequency - most likely", 2, ""),
    ("tef_max", "Threat event frequency - max", 6, ""),
    ("vuln_min", "Vulnerability - min (%)", 5, "Probability a threat event becomes a loss event, given the vendor's controls."),
    ("vuln_ml", "Vulnerability - most likely (%)", 20, ""),
    ("vuln_max", "Vulnerability - max (%)", 45, ""),
    ("pl_min", "Primary loss per event - min (EUR)", 20000, "Response costs, productivity loss, replacement."),
    ("pl_ml", "Primary loss per event - most likely (EUR)", 150000, ""),
    ("pl_max", "Primary loss per event - max (EUR)", 900000, ""),
    ("sl_prob", "Probability of secondary loss (%)", 40, "Likelihood of regulator fines, litigation, customer churn."),
    ("sl_min", "Secondary loss - min (EUR)", 50000, "Fines and judgements, reputation damage, competitive advantage."),
    ("sl_ml", "Secondary loss - most likely (EUR)", 400000, ""),
    ("sl_max", "Secondary loss - max (EUR)", 4000000, ""),
    ("risk_appetite", "Annual risk appetite / tolerance (EUR)", 500000, "Board-approved loss tolerance for this scenario."),
    ("control_reduction", "Proposed control: vulnerability reduction (%)", 50, "Expected reduction in vulnerability from the proposed control."),
    ("control_cost", "Proposed control: annual cost (EUR)", 60000, "Annualised cost of the proposed control."),
]

VOLUME_LOSS_ML = {0: 15000, 1: 60000, 2: 250000, 3: 900000, 4: 3000000, 5: 9000000}


def suggest_inputs(vendor):
    """Pre-populate FAIR estimates from the vendor's BIA and control effectiveness."""
    p = {name: default for name, _, default, _ in FIELDS}
    bia = vendor.bia
    ce = (vendor.control_effectiveness or 40) / 100
    if bia is not None:
        ml = VOLUME_LOSS_ML.get(bia.data_volume or 0, 150000)
        ml = ml * (0.5 + 0.1 * (bia.financial_impact or 3))
        p.update(pl_min=round(ml * 0.15, -3), pl_ml=round(ml * 0.5, -3), pl_max=round(ml * 2.5, -3))
        reg = bia.regulatory_impact or 3
        p.update(sl_prob=min(90, 15 + reg * 12), sl_min=round(ml * 0.2, -3), sl_ml=round(ml, -3),
                 sl_max=round(ml * 5, -3))
        exposure = (bia.access_level or 0) + (vendor.tier and (5 - vendor.tier) or 2)
        p.update(tef_min=round(0.3 + exposure * 0.2, 1), tef_ml=round(1 + exposure * 0.6, 1),
                 tef_max=round(3 + exposure * 1.5, 1))
    vml = round(5 + (1 - ce) * 55)
    p.update(vuln_min=max(1, round(vml * 0.4)), vuln_ml=vml, vuln_max=min(100, round(vml * 1.8)))
    return p
