# Risk Methodology

The platform implements a transparent, auditable model so every number can be explained to a risk committee or auditor.

## 1. Business Impact Assessment → Inherent risk (0–100)

| Component | Weight | Inputs |
|---|---|---|
| Data exposure | 30% | most sensitive data type (special-category 5, financial/credentials 4, PII/IP 3, confidential 2) × 50%, record volume band × 35%, breadth of data types × 15% |
| Access to environment | 20% | none → isolated → user-level → network/API → privileged (0–4) |
| Business impact | 30% | C, I, A, financial, operational, regulatory, reputational (1–5). 60% mean + 40% max, so one severe impact is not averaged away |
| Service criticality | 20% | substitutability 50%, RTO 30% (≤4h = 1.0 … >1 week = 0), critical/important function flag 20% |

**Tier**: ≥65 → Tier 1 (Critical), ≥45 → Tier 2, ≥25 → Tier 3, else Tier 4. A vendor supporting a critical or important function (DORA Art. 3(22), NIS2) is at least Tier 2.

**Reassessment cadence**: Tier 1 = 6 months, Tier 2 = 12, Tier 3 = 24, Tier 4 = 36. Overdue reviews raise monitoring alerts.

## 2. Security assessment → Control effectiveness (0–100%)

* 37 controls in 12 domains, each weighted 1 (supporting), 2 (important) or 3 (key control).
* Answer values: Yes = 1, Partial = 0.5, No = 0, N/A = excluded.
* **Assurance discount**: a "Yes" with no evidence reference and not verified by an analyst counts as 0.85.
* Control effectiveness = Σ(value × weight) / Σ(weight). The same calculation per domain and per framework (over the controls mapped to it) gives domain scores and framework alignment.

## 3. Residual risk

```
Residual = Inherent × (1 − 0.85 × ControlEffectiveness) + MonitoringUplift      (clamped 0–100)
```

* Controls remove at most 85% of inherent risk. No control is perfect, and questionnaire answers are self-attested.
* A vendor that has not been assessed gets no control credit (residual = inherent).
* **Monitoring uplift**: unacknowledged alerts add Critical +10, High +5, Medium +2, Low +0.5 (capped at 20). An outside-in security rating below 65 adds 4, below 50 adds 8.
* **Rating**: ≥70 Critical, ≥50 High, ≥30 Medium, <30 Low.

## 4. Risk register (5×5 matrix)

For every control answered No or Partial a risk is created (or updated, if one is already open):

* **Likelihood** = control's base likelihood-if-missing (1–5), −1 if Partial, +1 if a key control is entirely missing.
* **Impact** = average of the BIA dimension most relevant to the domain (e.g. confidentiality/regulatory for data protection, availability/operational for BCP) and the vendor's overall impact level.
* **Level**: score 20–25 Critical, 12–19 High, 5–11 Medium, 1–4 Low.
* **Treatment SLA** (target date): Critical 30 days, High 60, Medium 90, Low 180.
* A remediation action is created from the control's recommendation.
* When a later assessment shows the control implemented, the assessment-sourced risk closes automatically, with a note.
* Treatments: Mitigate, Accept (a justification is required), Transfer, Avoid. Residual likelihood/impact record the target state after treatment.

## 5. Quantitative analysis (FAIR)

Based on the Open FAIR taxonomy:

* Threat Event Frequency (per year) and Vulnerability (%) are each estimated as min / most likely / max and sampled from a **modified PERT** distribution (λ = 4).
* Loss Event Frequency = TEF × Vulnerability. The number of loss events per simulated year is drawn from **Poisson(LEF)**.
* Each event costs Primary Loss (PERT) plus, with probability *p*, Secondary Loss (PERT): fines, litigation, reputation.
* The default run simulates 20,000 years and reports the mean ALE, P10/P50/P90/P95/P99, the probability of any loss, the probability of exceeding the board's risk appetite, a loss exceedance curve and a histogram.
* **Control evaluation**: the vulnerability is reduced by the proposed control's effectiveness and the simulation is re-run.
  `ROSI = (ALE_before − ALE_after − annual control cost) / annual control cost`.
* Inputs are pre-populated from the BIA (record volume, financial and regulatory impact, access level, tier) and the vendor's control effectiveness, as a starting point for calibrated expert estimates.

## 6. Framework references

| Framework | Use |
|---|---|
| ISO/IEC 27001:2022 Annex A | 5.19–5.23 supplier relationships, plus the technical controls in themes 5 and 8 |
| NIST CSF 2.0 | GV.SC (Cybersecurity Supply Chain Risk Management) and the Protect/Detect/Respond/Recover outcomes |
| SOC 2 TSC | CC1–CC9 common criteria, A1 availability, C1 confidentiality, P privacy |
| EU GDPR | Art. 28 processors, Art. 32 security of processing, Art. 33 breach notification, Art. 44–46 transfers |
| EU NIS2 | Art. 21(2)(a)–(j) risk-management measures (incl. (d) supply-chain security), Art. 23 reporting |
