# Insider Threat Investigation Playbook
**Document Source:** SentinelAI Project Knowledge Base  
**Category:** INSIDER_THREAT  
**Version:** 1.0  
**Classification:** TLP:AMBER (Internal Defensive Reference)

## Purpose
This playbook guides Security Operations Center (SOC) analysts through the triage, evaluation, and investigation of anomalous behavioral patterns indicative of potential insider risk. Unsupervised anomaly detection flags deviations from an employee's empirical baseline, requiring structured analyst verification to differentiate authorized operational changes from unauthorized insider activity.

## Observed Indicators
- Significant deviation in aggregate activity volume (`total_events`) exceeding peer norms (> 3.0σ).
- Concurrent spikes in multiple operational channels (e.g., authentication, external communications, and file access).
- Shifts in temporal activity profiles, including anomalous late-night or weekend system operations.
- New host or endpoint access without prior historical association.

## Investigation Steps
1. **Telemetry & Feature Review:**
   - Inspect the specific behavioral attributes driving the Isolation Forest anomaly score.
   - Review observed feature values against the employee's historical baseline mean and standard deviation.
2. **Identity & Role Verification:**
   - Confirm the employee's corporate department, role responsibility, and current operational assignments.
   - Verify whether the employee has recently transitioned roles or assumed on-call responsibilities.
3. **Temporal Correlation:**
   - Correlate digital session timestamps with physical building badge access or VPN session histories.
   - Determine whether anomalous hours align with scheduled release windows or urgent support tickets.
4. **Endpoint & Network Telemetry:**
   - Audit host workstation event logs for concurrent interactive logins or privilege escalations.
   - Check network proxy logs for unusual destination hosts or elevated bandwidth utilization.
5. **Cross-Case & Historical Correlation:**
   - Check for prior security alerts or open incident cases associated with the user account.
   - Review analyst notes from past investigations for established business context.

## Evidence That Should Be Collected
- Endpoint operating system event logs (Windows Security Log / Sysmon / auditd).
- Centralized domain controller Kerberos/NTLM authentication records.
- Physical facility access logs for the evaluated date range.
- Authorized change management tickets and manager verification records.

## False Positive Considerations
- Major project deadlines, quarter-end financial closes, or system migrations often cause benign operational surges.
- System administrators and DevOps engineers frequently exhibit high variance across machines and off-hours sessions.
- Employee travel across time zones can manifest as anomalous off-hours authentication.

## Escalation Criteria
- Anomaly scores exceeding critical thresholds (> 85/100) across consecutive business days.
- Co-occurrence of data access anomalies with mass removable media attachment or external forwarding.
- Unverified activity originating from privileged or executive accounts.
