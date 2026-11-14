# Security Incident Handling & Escalation Playbook
**Document Source:** SentinelAI Project Knowledge Base  
**Category:** INCIDENT_RESPONSE  
**Version:** 1.0  
**Classification:** TLP:AMBER (Internal Defensive Reference)

## Purpose
This playbook defines the standardized end-to-end incident response lifecycle for insider threat and behavioral anomaly investigations within SentinelAI. It aligns with standard cybersecurity incident handling frameworks to guide analysts from detection through post-incident review.

## Incident Lifecycle Phases

### 1. Preparation & Detection
- Behavioral anomaly models continuously monitor multi-vector employee telemetry against historical 20-feature baselines.
- Anomaly alerts are prioritized by Isolation Forest severity scores: CRITICAL (≥ 80), HIGH (60–79), MEDIUM (40–59), LOW (< 40).
- High-severity or multi-alert incidents are escalated to official SOC cases (`CASE-YYYYMMDD-XXXX`).

### 2. Triage & Scoping
- The assigned Tier 1/2 analyst reviews the automated incident brief and structured evidence package.
- Identify the affected identity, scope of systems involved, and temporal duration of the anomalous pattern.
- Formulate an initial hypothesis: False Positive, Benign Business Exception, Account Compromise, or Potential Insider Threat.

### 3. Containment & Remediation
- **Low/Medium Risk:** Continue monitoring; contact employee line manager for routine business justification.
- **High Risk:** Revoke active VPN/web sessions, trigger mandatory password reset, and require MFA re-enrollment.
- **Critical Risk (Active Exfiltration):** Coordinate with IT security to isolate compromised endpoint workstations, block destination domains at the perimeter firewall, and disable affected AD user accounts.

### 4. Eradication & Recovery
- Remove unauthorized tools, external media staging directories, or illegitimate persistence mechanisms.
- Validate data loss boundaries by cross-referencing file copy counts against DLP hashes.
- Restore account access once operational authorization is formally re-established.

### 5. Post-Incident Review & Case Resolution
- Document full findings in the SentinelAI case dossier with append-only analyst notes.
- Select an authoritative resolution finding from the standard taxonomy:
  - `CONFIRMED_INCIDENT`
  - `FALSE_POSITIVE`
  - `BENIGN`
  - `ACCOUNT_COMPROMISE`
  - `POLICY_VIOLATION`
  - `UNDETERMINED`
- Record final resolution summary, close the incident case, and update internal detection baselines where appropriate.

## Evidence Retention Guidelines
- Preserve forensic disk images, memory captures, and raw network packet dumps in evidence storage with verifiable SHA-256 hashes.
- Retain complete case audit timelines and analyst notes for minimum compliance periods (typically 1–3 years).
