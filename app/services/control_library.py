"""
Third-party security control library.

Each control is a questionnaire item sent to a vendor. Controls are grouped
into security domains and mapped to the frameworks most commonly used to
govern supplier risk in Ireland / the EU:

  * ISO/IEC 27001:2022 Annex A
  * NIST Cybersecurity Framework (CSF) 2.0
  * AICPA SOC 2 Trust Services Criteria (2017, revised 2022)
  * EU GDPR (Regulation 2016/679)
  * EU NIS2 Directive (2022/2555) Article 21(2) risk-management measures

`weight` expresses how much the control matters to the overall control
effectiveness score (1 = supporting, 2 = important, 3 = critical/key control).
`likelihood_if_missing` is the base likelihood (1-5) of a related threat event
materialising when the control is absent; it is used to auto-generate risks.
"""

FRAMEWORKS = {
    "ISO27001": {
        "name": "ISO/IEC 27001:2022",
        "description": "International standard for information security management systems (Annex A controls).",
    },
    "NIST_CSF": {
        "name": "NIST CSF 2.0",
        "description": "NIST Cybersecurity Framework 2.0 functions: Govern, Identify, Protect, Detect, Respond, Recover.",
    },
    "SOC2": {
        "name": "SOC 2 (TSC)",
        "description": "AICPA Trust Services Criteria for Security, Availability, Confidentiality and Privacy.",
    },
    "GDPR": {
        "name": "EU GDPR",
        "description": "General Data Protection Regulation obligations relevant to processors and sub-processors.",
    },
    "NIS2": {
        "name": "EU NIS2 Directive",
        "description": "Article 21(2) cybersecurity risk-management measures for essential and important entities.",
    },
}

DOMAINS = {
    "GOV": "Governance & Security Policy",
    "RSK": "Risk Management & Compliance",
    "IAM": "Identity & Access Management",
    "DAT": "Data Protection & Privacy",
    "NET": "Network & Infrastructure Security",
    "VUL": "Vulnerability & Patch Management",
    "LOG": "Logging & Security Monitoring",
    "IR": "Incident Response",
    "BCP": "Business Continuity & Disaster Recovery",
    "SDL": "Secure Development Lifecycle",
    "HR": "Personnel Security & Awareness",
    "TPM": "Fourth-Party / Sub-processor Management",
}

# Risk category used when a gap in the domain generates a risk.
DOMAIN_RISK_CATEGORY = {
    "GOV": "Governance",
    "RSK": "Compliance",
    "IAM": "Unauthorised Access",
    "DAT": "Data Breach",
    "NET": "Cyber Attack",
    "VUL": "Cyber Attack",
    "LOG": "Detection Failure",
    "IR": "Incident Handling",
    "BCP": "Service Disruption",
    "SDL": "Application Security",
    "HR": "Insider Threat",
    "TPM": "Supply Chain",
}

CONTROLS = [
    # ---------------------------------------------------------------- GOV
    {
        "id": "GOV-01", "domain": "GOV", "weight": 3, "likelihood_if_missing": 3,
        "question": "Does the vendor maintain a documented information security policy, approved by senior management and reviewed at least annually?",
        "guidance": "Request the policy document, approval record and last review date.",
        "risk_title": "No management-approved information security policy",
        "recommendation": "Require the vendor to establish and approve an information security policy and evidence annual review.",
        "mappings": {"ISO27001": ["A.5.1"], "NIST_CSF": ["GV.PO-01"], "SOC2": ["CC1.1", "CC5.3"], "NIS2": ["Art.21(2)(a)"]},
    },
    {
        "id": "GOV-02", "domain": "GOV", "weight": 2, "likelihood_if_missing": 3,
        "question": "Is there a named individual (e.g. CISO) accountable for information security with defined roles and responsibilities?",
        "guidance": "Organisation chart, RACI or job description for security leadership.",
        "risk_title": "No clear accountability for security at vendor",
        "recommendation": "Vendor to appoint an accountable security lead and document security roles and responsibilities.",
        "mappings": {"ISO27001": ["A.5.2"], "NIST_CSF": ["GV.RR-02"], "SOC2": ["CC1.3"], "NIS2": ["Art.21(2)(a)"]},
    },
    {
        "id": "GOV-03", "domain": "GOV", "weight": 3, "likelihood_if_missing": 2,
        "question": "Does the vendor hold a current independent security certification or attestation (ISO 27001 certificate or SOC 2 Type II report)?",
        "guidance": "Obtain the certificate/report, scope statement and validity dates. Check the scope covers the contracted services.",
        "risk_title": "No independent assurance over vendor security controls",
        "recommendation": "Request an ISO 27001 certificate or SOC 2 Type II report covering in-scope services, or perform an on-site audit.",
        "mappings": {"ISO27001": ["A.5.35"], "NIST_CSF": ["GV.SC-07"], "SOC2": ["CC4.1"], "NIS2": ["Art.21(2)(f)"]},
    },
    # ---------------------------------------------------------------- RSK
    {
        "id": "RSK-01", "domain": "RSK", "weight": 2, "likelihood_if_missing": 3,
        "question": "Does the vendor perform a formal information security risk assessment at least annually and maintain a risk register?",
        "guidance": "Risk methodology, latest risk register extract and treatment plan.",
        "risk_title": "Vendor does not formally assess its own security risks",
        "recommendation": "Vendor to implement a documented risk assessment methodology and annual risk review.",
        "mappings": {"ISO27001": ["A.5.7", "Cl.6.1.2"], "NIST_CSF": ["GV.RM-01", "ID.RA-05"], "SOC2": ["CC3.1", "CC3.2"], "NIS2": ["Art.21(2)(a)"]},
    },
    {
        "id": "RSK-02", "domain": "RSK", "weight": 2, "likelihood_if_missing": 2,
        "question": "Does the vendor maintain an up-to-date inventory of information assets and systems used to deliver the service?",
        "guidance": "Asset inventory or CMDB extract for in-scope systems.",
        "risk_title": "Incomplete asset inventory for in-scope services",
        "recommendation": "Vendor to maintain a complete asset inventory with owners for all systems processing client data.",
        "mappings": {"ISO27001": ["A.5.9"], "NIST_CSF": ["ID.AM-01", "ID.AM-02"], "SOC2": ["CC6.1"], "NIS2": ["Art.21(2)(i)"]},
    },
    {
        "id": "RSK-03", "domain": "RSK", "weight": 2, "likelihood_if_missing": 2,
        "question": "Has the vendor identified the legal, regulatory and contractual security requirements that apply to the service?",
        "guidance": "Compliance register listing GDPR, sector regulations (e.g. DORA, NIS2) and contractual obligations.",
        "risk_title": "Regulatory obligations not identified by vendor",
        "recommendation": "Vendor to maintain a compliance obligations register and map obligations to controls.",
        "mappings": {"ISO27001": ["A.5.31"], "NIST_CSF": ["GV.OC-03"], "SOC2": ["CC2.3"], "GDPR": ["Art.5(2)"]},
    },
    # ---------------------------------------------------------------- IAM
    {
        "id": "IAM-01", "domain": "IAM", "weight": 3, "likelihood_if_missing": 4,
        "question": "Is multi-factor authentication (MFA) enforced for all remote access, administrative access and access to systems holding client data?",
        "guidance": "Screenshot of IdP / conditional-access policy; list of exceptions.",
        "risk_title": "MFA not enforced on remote or privileged access",
        "recommendation": "Enforce phishing-resistant MFA for all remote, privileged and client-data access within 90 days.",
        "mappings": {"ISO27001": ["A.8.5"], "NIST_CSF": ["PR.AA-03"], "SOC2": ["CC6.1"], "NIS2": ["Art.21(2)(j)"]},
    },
    {
        "id": "IAM-02", "domain": "IAM", "weight": 3, "likelihood_if_missing": 3,
        "question": "Is privileged access restricted on a least-privilege basis, managed through a PAM solution or equivalent, and logged?",
        "guidance": "PAM tooling description, list of privileged accounts, session logging evidence.",
        "risk_title": "Excessive or unmanaged privileged access",
        "recommendation": "Implement privileged access management with just-in-time elevation and session recording.",
        "mappings": {"ISO27001": ["A.8.2"], "NIST_CSF": ["PR.AA-05"], "SOC2": ["CC6.3"], "NIS2": ["Art.21(2)(i)"]},
    },
    {
        "id": "IAM-03", "domain": "IAM", "weight": 2, "likelihood_if_missing": 3,
        "question": "Are user access rights reviewed at least quarterly and revoked within 24 hours of termination?",
        "guidance": "Last access review sign-off and joiner/mover/leaver procedure.",
        "risk_title": "Access rights not reviewed or revoked promptly",
        "recommendation": "Vendor to implement quarterly access recertification and automated leaver de-provisioning.",
        "mappings": {"ISO27001": ["A.5.18", "A.6.5"], "NIST_CSF": ["PR.AA-05"], "SOC2": ["CC6.2"], "NIS2": ["Art.21(2)(i)"]},
    },
    {
        "id": "IAM-04", "domain": "IAM", "weight": 1, "likelihood_if_missing": 2,
        "question": "Are unique user IDs used for every individual, with shared/generic accounts prohibited or strictly controlled?",
        "guidance": "Identity management standard; list of approved service accounts.",
        "risk_title": "Shared accounts prevent individual accountability",
        "recommendation": "Eliminate shared accounts; vault and monitor any remaining service accounts.",
        "mappings": {"ISO27001": ["A.5.16"], "NIST_CSF": ["PR.AA-01"], "SOC2": ["CC6.1"]},
    },
    # ---------------------------------------------------------------- DAT
    {
        "id": "DAT-01", "domain": "DAT", "weight": 3, "likelihood_if_missing": 3,
        "question": "Is client data encrypted at rest (AES-256 or equivalent) and in transit (TLS 1.2+), with keys managed securely?",
        "guidance": "Encryption standard, key management procedure, TLS configuration scan.",
        "risk_title": "Client data not adequately encrypted",
        "recommendation": "Require AES-256 encryption at rest, TLS 1.2+ in transit, and documented key management (HSM/KMS).",
        "mappings": {"ISO27001": ["A.8.24"], "NIST_CSF": ["PR.DS-01", "PR.DS-02"], "SOC2": ["CC6.1", "CC6.7"], "GDPR": ["Art.32(1)(a)"], "NIS2": ["Art.21(2)(h)"]},
    },
    {
        "id": "DAT-02", "domain": "DAT", "weight": 3, "likelihood_if_missing": 2,
        "question": "Has the vendor signed a Data Processing Agreement (DPA) that meets GDPR Article 28 requirements?",
        "guidance": "Executed DPA including processing instructions, confidentiality, sub-processor and audit clauses.",
        "risk_title": "No GDPR Article 28 compliant data processing agreement",
        "recommendation": "Execute an Article 28 compliant DPA before any personal data is shared.",
        "mappings": {"ISO27001": ["A.5.20", "A.5.34"], "NIST_CSF": ["GV.SC-05"], "SOC2": ["P6.1"], "GDPR": ["Art.28"]},
    },
    {
        "id": "DAT-03", "domain": "DAT", "weight": 2, "likelihood_if_missing": 2,
        "question": "Is client personal data stored and processed only within the EEA, or are transfers protected by an adequacy decision or SCCs with a transfer impact assessment?",
        "guidance": "Data location statement, SCCs and transfer impact assessment.",
        "risk_title": "Unlawful international transfer of personal data",
        "recommendation": "Confirm data residency; put SCCs and a transfer impact assessment in place for any non-EEA processing.",
        "mappings": {"ISO27001": ["A.5.34"], "NIST_CSF": ["GV.OC-03"], "GDPR": ["Art.44", "Art.46"]},
    },
    {
        "id": "DAT-04", "domain": "DAT", "weight": 2, "likelihood_if_missing": 2,
        "question": "Are there documented data retention and secure deletion procedures, including return/destruction of data at contract end?",
        "guidance": "Retention schedule, deletion certificates, offboarding procedure.",
        "risk_title": "Client data retained or not securely destroyed",
        "recommendation": "Contractually require secure deletion with certificate of destruction at contract termination.",
        "mappings": {"ISO27001": ["A.8.10"], "NIST_CSF": ["PR.DS-01"], "SOC2": ["C1.2"], "GDPR": ["Art.5(1)(e)", "Art.28(3)(g)"]},
    },
    {
        "id": "DAT-05", "domain": "DAT", "weight": 1, "likelihood_if_missing": 2,
        "question": "Are data loss prevention (DLP) controls deployed to detect or block exfiltration of sensitive data?",
        "guidance": "DLP tooling and policy description.",
        "risk_title": "No data loss prevention controls",
        "recommendation": "Deploy DLP for email, endpoints and cloud storage handling client data.",
        "mappings": {"ISO27001": ["A.8.12"], "NIST_CSF": ["PR.DS-01"], "SOC2": ["CC6.7"], "GDPR": ["Art.32"]},
    },
    # ---------------------------------------------------------------- NET
    {
        "id": "NET-01", "domain": "NET", "weight": 2, "likelihood_if_missing": 3,
        "question": "Are networks segmented so that systems processing client data are isolated from corporate and untrusted networks?",
        "guidance": "Network architecture diagram, firewall rule review.",
        "risk_title": "Flat network enables lateral movement",
        "recommendation": "Segment client-data environments with deny-by-default firewall policies.",
        "mappings": {"ISO27001": ["A.8.20", "A.8.22"], "NIST_CSF": ["PR.IR-01"], "SOC2": ["CC6.6"], "NIS2": ["Art.21(2)(e)"]},
    },
    {
        "id": "NET-02", "domain": "NET", "weight": 2, "likelihood_if_missing": 3,
        "question": "Are endpoints and servers protected by EDR/anti-malware and hardened to a recognised baseline (e.g. CIS Benchmarks)?",
        "guidance": "EDR coverage report; configuration baseline standard.",
        "risk_title": "Endpoints lack EDR or secure configuration",
        "recommendation": "Deploy EDR to 100% of endpoints and servers; enforce CIS-aligned hardening.",
        "mappings": {"ISO27001": ["A.8.1", "A.8.7", "A.8.9"], "NIST_CSF": ["PR.PS-01"], "SOC2": ["CC6.8"], "NIS2": ["Art.21(2)(g)"]},
    },
    {
        "id": "NET-03", "domain": "NET", "weight": 2, "likelihood_if_missing": 2,
        "question": "If cloud services are used, are they configured according to provider security best practice and monitored with CSPM?",
        "guidance": "Cloud security posture report; shared-responsibility matrix.",
        "risk_title": "Cloud misconfiguration exposure",
        "recommendation": "Vendor to implement cloud security posture management and remediate high findings within 30 days.",
        "mappings": {"ISO27001": ["A.5.23"], "NIST_CSF": ["PR.PS-01"], "SOC2": ["CC6.6"], "NIS2": ["Art.21(2)(e)"]},
    },
    # ---------------------------------------------------------------- VUL
    {
        "id": "VUL-01", "domain": "VUL", "weight": 3, "likelihood_if_missing": 4,
        "question": "Are critical security patches applied within 14 days and high-severity patches within 30 days?",
        "guidance": "Patch management policy and patch compliance report.",
        "risk_title": "Delayed patching of critical vulnerabilities",
        "recommendation": "Enforce patch SLAs (critical 14 days / high 30 days) and report compliance monthly.",
        "mappings": {"ISO27001": ["A.8.8"], "NIST_CSF": ["ID.RA-01", "PR.PS-02"], "SOC2": ["CC7.1"], "NIS2": ["Art.21(2)(e)"]},
    },
    {
        "id": "VUL-02", "domain": "VUL", "weight": 2, "likelihood_if_missing": 3,
        "question": "Are authenticated vulnerability scans run at least monthly and independent penetration tests performed at least annually?",
        "guidance": "Latest scan summary and pen-test executive summary with remediation status.",
        "risk_title": "No regular vulnerability scanning or penetration testing",
        "recommendation": "Require monthly scanning and an annual CREST-accredited penetration test with findings shared.",
        "mappings": {"ISO27001": ["A.8.8", "A.8.29"], "NIST_CSF": ["ID.RA-01"], "SOC2": ["CC7.1", "CC4.1"], "NIS2": ["Art.21(2)(e)", "Art.21(2)(f)"]},
    },
    {
        "id": "VUL-03", "domain": "VUL", "weight": 1, "likelihood_if_missing": 2,
        "question": "Does the vendor operate a coordinated vulnerability disclosure process?",
        "guidance": "Published security.txt / VDP or bug bounty programme.",
        "risk_title": "No vulnerability disclosure process",
        "recommendation": "Vendor to publish a vulnerability disclosure policy and security contact.",
        "mappings": {"ISO27001": ["A.8.8"], "NIST_CSF": ["ID.RA-08"], "SOC2": ["CC7.1"], "NIS2": ["Art.21(2)(e)"]},
    },
    # ---------------------------------------------------------------- LOG
    {
        "id": "LOG-01", "domain": "LOG", "weight": 2, "likelihood_if_missing": 3,
        "question": "Are security events centrally logged (SIEM), retained for at least 12 months, and protected from tampering?",
        "guidance": "SIEM architecture, log source list, retention configuration.",
        "risk_title": "Insufficient security logging and retention",
        "recommendation": "Centralise logs from all in-scope systems in a SIEM with 12-month immutable retention.",
        "mappings": {"ISO27001": ["A.8.15"], "NIST_CSF": ["DE.CM-01", "DE.CM-09"], "SOC2": ["CC7.2"], "NIS2": ["Art.21(2)(b)"]},
    },
    {
        "id": "LOG-02", "domain": "LOG", "weight": 2, "likelihood_if_missing": 3,
        "question": "Is there 24x7 security monitoring (internal SOC or MDR provider) with defined alert triage SLAs?",
        "guidance": "SOC/MDR contract, alert handling runbook, mean time to detect metrics.",
        "risk_title": "No continuous security monitoring",
        "recommendation": "Vendor to establish 24x7 monitoring via SOC or managed detection and response service.",
        "mappings": {"ISO27001": ["A.8.16"], "NIST_CSF": ["DE.CM-01", "DE.AE-02"], "SOC2": ["CC7.2", "CC7.3"], "NIS2": ["Art.21(2)(b)"]},
    },
    # ---------------------------------------------------------------- IR
    {
        "id": "IR-01", "domain": "IR", "weight": 3, "likelihood_if_missing": 3,
        "question": "Does the vendor have a documented and tested incident response plan (tested at least annually)?",
        "guidance": "IR plan and evidence of last tabletop exercise with lessons learned.",
        "risk_title": "Untested or missing incident response plan",
        "recommendation": "Vendor to document an IR plan and run an annual tabletop exercise including client notification.",
        "mappings": {"ISO27001": ["A.5.24", "A.5.26", "A.5.27"], "NIST_CSF": ["RS.MA-01"], "SOC2": ["CC7.4"], "NIS2": ["Art.21(2)(b)"]},
    },
    {
        "id": "IR-02", "domain": "IR", "weight": 3, "likelihood_if_missing": 3,
        "question": "Will the vendor notify us of a security incident or personal data breach affecting our data without undue delay (within 24 hours)?",
        "guidance": "Contractual breach-notification clause and notification procedure.",
        "risk_title": "Breach notification timeline incompatible with regulatory deadlines",
        "recommendation": "Contractually require notification within 24 hours to support the 72-hour GDPR and 24-hour NIS2 early-warning deadlines.",
        "mappings": {"ISO27001": ["A.5.24", "A.6.8"], "NIST_CSF": ["RS.CO-02"], "SOC2": ["CC7.3", "CC2.3"], "GDPR": ["Art.33(2)"], "NIS2": ["Art.23"]},
    },
    {
        "id": "IR-03", "domain": "IR", "weight": 1, "likelihood_if_missing": 2,
        "question": "Does the vendor preserve forensic evidence and support client investigations after an incident?",
        "guidance": "Evidence handling procedure; contractual cooperation clause.",
        "risk_title": "Limited forensic support after incidents",
        "recommendation": "Include forensic cooperation and evidence-preservation obligations in the contract.",
        "mappings": {"ISO27001": ["A.5.28"], "NIST_CSF": ["RS.AN-03"], "SOC2": ["CC7.4"]},
    },
    # ---------------------------------------------------------------- BCP
    {
        "id": "BCP-01", "domain": "BCP", "weight": 3, "likelihood_if_missing": 3,
        "question": "Does the vendor maintain business continuity and disaster recovery plans with RTO/RPO aligned to our requirements, tested at least annually?",
        "guidance": "BC/DR plan, defined RTO/RPO, last DR test report.",
        "risk_title": "Vendor cannot meet recovery time objectives",
        "recommendation": "Vendor to align RTO/RPO with the contracted service levels and evidence an annual DR test.",
        "mappings": {"ISO27001": ["A.5.29", "A.5.30"], "NIST_CSF": ["RC.RP-01"], "SOC2": ["CC9.1", "A1.3"], "NIS2": ["Art.21(2)(c)"]},
    },
    {
        "id": "BCP-02", "domain": "BCP", "weight": 2, "likelihood_if_missing": 3,
        "question": "Are backups performed regularly, stored offline/immutably, encrypted, and restore-tested?",
        "guidance": "Backup policy, immutability configuration, restore test log.",
        "risk_title": "Backups vulnerable to ransomware or untested",
        "recommendation": "Implement immutable, encrypted backups with quarterly restore testing.",
        "mappings": {"ISO27001": ["A.8.13"], "NIST_CSF": ["PR.DS-11"], "SOC2": ["A1.2"], "GDPR": ["Art.32(1)(c)"], "NIS2": ["Art.21(2)(c)"]},
    },
    {
        "id": "BCP-03", "domain": "BCP", "weight": 1, "likelihood_if_missing": 2,
        "question": "Is the service architected with redundancy (e.g. multi-availability-zone) to avoid single points of failure?",
        "guidance": "High-availability architecture description; historical uptime.",
        "risk_title": "Single points of failure in service architecture",
        "recommendation": "Vendor to implement redundant infrastructure across at least two availability zones.",
        "mappings": {"ISO27001": ["A.8.14"], "NIST_CSF": ["PR.IR-03"], "SOC2": ["A1.1"], "NIS2": ["Art.21(2)(c)"]},
    },
    # ---------------------------------------------------------------- SDL
    {
        "id": "SDL-01", "domain": "SDL", "weight": 2, "likelihood_if_missing": 3,
        "question": "Does the vendor follow a secure software development lifecycle including threat modelling, secure coding standards and code review?",
        "guidance": "SDLC policy, secure coding standard (e.g. OWASP ASVS), code review evidence.",
        "risk_title": "Insecure software development practices",
        "recommendation": "Adopt a secure SDLC aligned with OWASP SAMM / NIST SSDF.",
        "mappings": {"ISO27001": ["A.8.25", "A.8.28"], "NIST_CSF": ["PR.PS-06"], "SOC2": ["CC8.1"], "NIS2": ["Art.21(2)(e)"]},
    },
    {
        "id": "SDL-02", "domain": "SDL", "weight": 2, "likelihood_if_missing": 3,
        "question": "Are SAST/DAST and software composition analysis (dependency scanning) integrated into the CI/CD pipeline?",
        "guidance": "Pipeline configuration and tooling list; SBOM availability.",
        "risk_title": "Vulnerable code or dependencies shipped to production",
        "recommendation": "Integrate SAST, DAST and SCA in CI/CD; provide an SBOM on request.",
        "mappings": {"ISO27001": ["A.8.29"], "NIST_CSF": ["PR.PS-06", "GV.SC-04"], "SOC2": ["CC8.1"], "NIS2": ["Art.21(2)(e)"]},
    },
    {
        "id": "SDL-03", "domain": "SDL", "weight": 1, "likelihood_if_missing": 2,
        "question": "Are production changes subject to formal change management with approval, testing and rollback?",
        "guidance": "Change management procedure and sample change records.",
        "risk_title": "Uncontrolled changes to production",
        "recommendation": "Vendor to enforce change approval, segregation of duties and rollback plans.",
        "mappings": {"ISO27001": ["A.8.32"], "NIST_CSF": ["PR.PS-01"], "SOC2": ["CC8.1"]},
    },
    # ---------------------------------------------------------------- HR
    {
        "id": "HR-01", "domain": "HR", "weight": 2, "likelihood_if_missing": 3,
        "question": "Do all staff complete security awareness training on hire and annually, including phishing simulations?",
        "guidance": "Training completion rates and phishing simulation results.",
        "risk_title": "Staff susceptible to phishing and social engineering",
        "recommendation": "Mandate annual awareness training (target >95% completion) and quarterly phishing simulations.",
        "mappings": {"ISO27001": ["A.6.3"], "NIST_CSF": ["PR.AT-01"], "SOC2": ["CC2.2"], "NIS2": ["Art.21(2)(g)"]},
    },
    {
        "id": "HR-02", "domain": "HR", "weight": 1, "likelihood_if_missing": 2,
        "question": "Are background checks performed on staff with access to client data, and are confidentiality agreements signed?",
        "guidance": "Screening policy and NDA template.",
        "risk_title": "Unscreened personnel with access to client data",
        "recommendation": "Require pre-employment screening and NDAs for all staff with client-data access.",
        "mappings": {"ISO27001": ["A.6.1", "A.6.6"], "NIST_CSF": ["GV.RR-04"], "SOC2": ["CC1.4"], "NIS2": ["Art.21(2)(i)"]},
    },
    # ---------------------------------------------------------------- TPM
    {
        "id": "TPM-01", "domain": "TPM", "weight": 3, "likelihood_if_missing": 3,
        "question": "Does the vendor assess the security of its own sub-processors/suppliers before onboarding and periodically thereafter?",
        "guidance": "Supplier risk management procedure and sample assessments.",
        "risk_title": "Unmanaged fourth-party (sub-processor) risk",
        "recommendation": "Vendor to implement a supplier security assessment programme with flow-down of contractual controls.",
        "mappings": {"ISO27001": ["A.5.19", "A.5.21", "A.5.22"], "NIST_CSF": ["GV.SC-06", "GV.SC-07"], "SOC2": ["CC9.2"], "GDPR": ["Art.28(4)"], "NIS2": ["Art.21(2)(d)"]},
    },
    {
        "id": "TPM-02", "domain": "TPM", "weight": 2, "likelihood_if_missing": 2,
        "question": "Does the vendor maintain and share a current list of sub-processors and notify us before adding new ones?",
        "guidance": "Sub-processor list and change-notification mechanism.",
        "risk_title": "Lack of visibility over sub-processors",
        "recommendation": "Require a published sub-processor list and 30-day prior notice of changes with right to object.",
        "mappings": {"ISO27001": ["A.5.20"], "NIST_CSF": ["GV.SC-04"], "SOC2": ["CC9.2"], "GDPR": ["Art.28(2)"], "NIS2": ["Art.21(2)(d)"]},
    },
    {
        "id": "TPM-03", "domain": "TPM", "weight": 2, "likelihood_if_missing": 2,
        "question": "Does the contract grant us the right to audit the vendor's security controls (or rely on independent reports)?",
        "guidance": "Right-to-audit clause in master services agreement.",
        "risk_title": "No contractual right to audit vendor",
        "recommendation": "Negotiate a right-to-audit clause or contractual reliance on annual independent assurance reports.",
        "mappings": {"ISO27001": ["A.5.20", "A.5.22"], "NIST_CSF": ["GV.SC-05"], "SOC2": ["CC9.2"], "GDPR": ["Art.28(3)(h)"], "NIS2": ["Art.21(2)(d)"]},
    },
]

CONTROLS_BY_ID = {c["id"]: c for c in CONTROLS}

ANSWER_CHOICES = [
    ("yes", "Yes - fully implemented"),
    ("partial", "Partially implemented"),
    ("no", "No / not implemented"),
    ("na", "Not applicable"),
]

ANSWER_SCORES = {"yes": 1.0, "partial": 0.5, "no": 0.0}


def controls_by_domain():
    grouped = {}
    for c in CONTROLS:
        grouped.setdefault(c["domain"], []).append(c)
    return [(code, DOMAINS[code], grouped.get(code, [])) for code in DOMAINS]


def framework_coverage():
    """Return, for each framework, the set of references covered by the library."""
    cov = {}
    for key in FRAMEWORKS:
        refs = set()
        n = 0
        for c in CONTROLS:
            r = c["mappings"].get(key)
            if r:
                refs.update(r)
                n += 1
        cov[key] = {"references": sorted(refs), "controls": n}
    return cov
