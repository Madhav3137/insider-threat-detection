# Model Card — SentinelAI Isolation Forest Behavioral Anomaly Detector

**Model Version**: 1.0.0 (Production-Locked)  
**Model Date**: Recorded Baseline  
**Model Type**: Unsupervised Tree Ensemble (`sklearn.ensemble.IsolationForest`)  
**Preprocessor**: Median-Interquartile Scaling (`sklearn.preprocessing.RobustScaler`)  
**Primary Artifact**: `models/isolation_forest_primary.joblib`  
**Scaler Artifact**: `models/scaler.joblib`  

---

## 1. Intended Use & Scope

### Primary Intended Use
- **Behavioral Anomaly Detection**: Identifying statistical outliers across multi-channel enterprise activity logs (logons, device connections, emails, web browsing, file interactions).
- **SOC Alert Triage & Prioritization**: Ranking high-volume user-day observations to surface investigative candidates for human security operations center (SOC) analysts.
- **Evidence Synthesis Input**: Serving feature deviation inputs into the SentinelAI Case Management and Grounded AI Investigation pipelines.

### Prohibited / Out-of-Scope Uses
- **Autonomous Remediation**: Must **never** be used to trigger automatic account suspensions, employee terminations, or active endpoint lockdowns without human oversight.
- **Definitive Malicious Classifier**: Must **never** be treated as proof of malicious criminal intent or policy violation. An anomaly is an atypical pattern, not an adjudication of guilt.
- **Direct Public Internet Traffic**: Intended strictly for internal enterprise user telemetry.

---

## 2. Model Input: Authoritative 20 Production Features

The model accepts a numerical vector of exactly 20 features aggregated per user-day:

1. `login_count`: Total successful logon events.
2. `unique_login_computers`: Distinct machine hostnames accessed.
3. `after_hours_login_count`: Logons between 18:00 and 07:00 local time.
4. `weekend_login_count`: Logons occurring on Saturday or Sunday.
5. `usb_connect_count`: Count of USB mass storage device connections.
6. `usb_disconnect_count`: Count of USB disconnection events.
7. `unique_devices`: Number of unique removable media serial identifiers.
8. `files_copied`: Number of individual files transferred to removable devices.
9. `unique_files`: Count of distinct file names accessed.
10. `unique_file_types`: Count of distinct file extensions (.pdf, .docx, .zip, etc.).
11. `emails_sent`: Total outbound email messages sent.
12. `external_email_count`: Messages sent to external (non-corporate) domains.
13. `total_attachment_count`: Cumulative attachment count across all emails.
14. `emails_with_attachments`: Number of sent emails containing $\ge 1$ attachment.
15. `after_hours_email_count`: Emails transmitted during after-hours periods.
16. `large_email_count`: Emails with total size exceeding 5 MB.
17. `web_request_count`: Total HTTP/HTTPS web requests recorded by network proxy.
18. `unique_domains`: Number of distinct top-level domains visited.
19. `after_hours_web_count`: Web requests logged during after-hours periods.
20. `total_events`: Sum of all logged activity across all channels.

*Note: `job_search_visits` and `cloud_storage_visits` are strictly excluded from the production vector to eliminate target leakage.*

---

## 3. Model Output

1. **Raw Decision Function**: Float value representing mean path length deviation in the isolation forest (negative values indicate anomalies).
2. **Binary Anomaly Flag**: Boolean (`True` if anomaly, `False` if typical).
3. **Normalized Anomaly Score**: Scaled percentile ranking on $[0.0, 100.0]$.
4. **Severity Classification**:
   - `CRITICAL`: Score $\ge 80$
   - `HIGH`: $65 \le \text{Score} < 80$
   - `MEDIUM`: $50 \le \text{Score} < 65$
   - `LOW`: $\text{Score} < 50$

---

## 4. Training Data & Partitioning

- **Source Dataset**: Carnegie Mellon University (CMU) CERT Insider Threat Test Dataset r4.2.
- **Total Dataset Size**: 330,452 user-days across 1,000 synthetic employees over 501 calendar days (2010-01-02 to 2011-05-17).
- **Chronological Split**:
  - **Train**: 239,854 user-days (72.6%) (Unsupervised; zero ground-truth exposure).
  - **Validation**: 45,138 user-days (13.7%).
  - **Test**: 45,460 user-days (13.8%).

---

## 5. Quantitative Performance Summary

- **ROC-AUC**: **0.8215** on test holdout.
- **PR-AUC**: **0.00467** (against 0.00145 base prevalence).
- **False Positive Rate**: **1.44%** at default contamination threshold.
- **Precision / Recall**: 0.0000 at default arbitrary cutoff, illustrating the need for analyst ranking rather than rigid binary classification.

---

## 6. Known Limitations & Failure Modes

1. **Statistical Anomaly $\neq$ Malicious Intent**: Legitimate operations (such as IT maintenance, quarterly financial closes, or project deadlines) naturally produce high statistical deviations.
2. **Extreme Class Imbalance**: Genuine insider threat incidents are exceptionally rare ($< 0.2\%$). Unsupervised models inherently flag benign outliers alongside true threats.
3. **Behavioral Camouflage (Stealth Threats)**: Insiders who operate within typical daily volume thresholds cannot be isolated by global activity counters alone.
4. **Temporal Context**: The model scores 24-hour windows independently; multi-week low-and-slow campaigns require longitudinal session correlation.
5. **Synthetic Dataset Artifacts**: CERT r4.2 was generated using stochastic user simulation models; while comprehensive, it may not capture all subtleties of live corporate environments.

---

## 7. Ethical Considerations

- **Employee Privacy**: Behavioral surveillance can erode workplace trust. SentinelAI enforces role-based access control and audit logging for all data queries.
- **Bias & Fair Treatment**: Non-standard working hours (e.g., remote workers in differing timezones) can trigger elevated after-hours scores. Triage guidelines require corroboration before taking investigative action.
