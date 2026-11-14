# Behavioral Feature Leakage Review & Threat Model Integrity Audit

This document presents a formal data leakage and threat modeling audit of all 22 behavioral features engineered in [`datasets/processed/user_day_features.csv`](file:///Users/madhavkansal/Documents/insider%20threat%20detection/datasets/processed/user_day_features.csv).

---

## 🛡️ 1. Audit Framework & Leakage Taxonomies

To guarantee that the **Isolation Forest** model performs true unsupervised anomaly detection rather than memorizing dataset artifacts, every feature was evaluated against five distinct leakage vectors:

1. **Ground-Truth / Answer-Key Leakage**:
   - *Risk*: Using labels, victim lists, or timestamps from `answers/insiders.csv` or `answers/r4.2-*/` during feature generation.
   - *Audit Finding*: **ZERO LEAKAGE**. The preprocessing and feature engineering pipelines (`preprocessing.py`, `feature_engineering.py`) strictly ingest raw telemetry from `datasets/cert-r4.2/r4.2/` only. No answer keys or ground truth directories were imported or referenced.
2. **Label Leakage**:
   - *Risk*: Features that directly encode the target classification (e.g., `is_malicious`).
   - *Audit Finding*: **ZERO LEAKAGE**. All features are strictly objective, observable behavioral counts (e.g. number of logins, number of USB connections).
3. **Future / Temporal Leakage**:
   - *Risk*: Features that incorporate information from future time steps (e.g. forward-looking rolling windows $[t, t+7]$, total future employee tenure, or resignation dates from future LDAP snapshots).
   - *Audit Finding*: **ZERO LEAKAGE**. Each row represents exactly one discrete calendar day $t$. All aggregations are bounded strictly within midnight-to-midnight of that specific observation date.
4. **Scenario-Specific / Data Snooping Leakage**:
   - *Risk*: Features that hard-code specific attack parameters directly mentioned in the synthetic red-team scenario descriptions (e.g., searching for `wikileaks.org` because Scenario 1 specifies Wikileaks).
   - *Audit Finding*: **IDENTIFIED RISK** in `job_search_visits` and `cloud_storage_visits`. (Analyzed in detail below).
5. **Entity / Population Leakage**:
   - *Risk*: Features computed relative to global post-hoc statistics that could artificially separate the 70 insiders from benign staff.
   - *Audit Finding*: **ZERO LEAKAGE**. All counts are unscaled raw daily tallies.

---

## 🔬 2. In-Depth Analysis of Scrutinized Features

### A. `cloud_storage_visits` (High Scenario-Specific Leakage Risk)
- **How it is calculated**: Counts daily HTTP requests where the extracted domain matches `{'wikileaks.org', 'dropbox.com', 'drive.google.com'}`.
- **Why it causes leakage**: 
  - In CERT Release 4.2, **Scenario 1** explicitly defines an employee who exfiltrates files to `wikileaks.org`.
  - In **Scenario 5**, the attacker uploads documents to `dropbox.com`.
  - Hard-coding these specific domains turns what should be an anomaly detection model into a brittle domain-matching rule. The model would learn: *"If domain is Wikileaks, flag as anomalous"*, rather than learning the general behavioral pattern: *"User suddenly deviated by visiting rare external transfer endpoints or shifting browsing diversity."*
- **Recommendation**:
  - **Exclude from Primary Model**: Remove from the primary feature vector to force the Isolation Forest to detect anomalous behavior without relying on attack domain signatures.
  - **Retain for Secondary Experiment**: Keep in the processed CSV so we can run an ablation experiment comparing *pure behavioral UEBA* vs. *threat-intel domain-enriched UEBA*.

---

### B. `job_search_visits` (Medium Scenario-Specific Leakage Risk)
- **How it is calculated**: Counts daily HTTP requests matching a fixed list of 10 employment portals (`monster.com`, `indeed.com`, `careerbuilder.com`, `simplyhired.com`, `linkedin.com`, `jobhuntersbible.com`, `job-hunt.org`, `craigslist.org`, `dice.com`, `jobing.com`).
- **Why it causes leakage**: 
  - In CERT Release 4.2, **Scenario 2** models employees browsing job sites and seeking competitor employment prior to stealing data.
  - While job-hunting is a recognized indicator of flight risk in commercial UEBA systems, hard-coding a static list of 10 sites overfits to the synthetic dataset generator.
- **Recommendation**:
  - **Exclude from Primary Model**: Rely instead on generalized browsing diversity metrics like `unique_domains` and `web_request_count`.
  - **Retain for Secondary Experiment**: Evaluate as an auxiliary risk-scoring indicator in a multi-model comparison.

---

### C. Temporal Features: `after_hours_login_count`, `after_hours_email_count`, `after_hours_web_count` (No Leakage / Legitimate UEBA Features)
- **How they are calculated**: Events occurring outside the standard corporate working window ($08\text{:00} \le \text{hour} < 18\text{:00}$).
- **Leakage Assessment**: **CLEAN / NO LEAKAGE**.
  - Defining work hours as 8:00 AM – 6:00 PM is a universal operational rule defined by corporate policy, not by looking at answer keys.
  - Thousands of normal employees work late or check email after hours; it is a continuous behavioral distribution, not an artificial label proxy.
- **Recommendation**: **Retain in Primary Model**.

---

### D. Communication Features: `external_email_count` & `large_email_count` (No Leakage / Legitimate UEBA Features)
- **How they are calculated**:
  - `external_email_count`: Outbound messages containing any recipient address not ending in the corporate domain `@dtaa.com`.
  - `large_email_count`: Sent messages containing attachments with body size exceeding 50 KB.
- **Leakage Assessment**: **CLEAN / NO LEAKAGE**.
  - Identifying external communications by filtering out the corporate email domain (`@dtaa.com`) is standard practice in Data Loss Prevention (DLP). It does not reference specific adversary email addresses from answer keys.
  - Missing values in `cc` and `bcc` are properly treated as empty lists, preventing record dropping.
- **Recommendation**: **Retain in Primary Model**.

---

## 📋 3. Comprehensive 22-Feature Leakage Audit Table

| Feature Name | Category | Leakage Risk | Audit Rationale | Recommended Action |
| :--- | :--- | :---: | :--- | :--- |
| **`login_count`** | Authentication | **None** | Objective daily count of logon events on day $t$. No scenario parameters. |  **Retain in Primary Model** |
| **`unique_login_computers`** | Authentication | **None** | Daily distinct workstation count. Captures lateral movement without labels. |  **Retain in Primary Model** |
| **`after_hours_login_count`** | Authentication | **None** | Policy-based business hour threshold ($< 8$ or $\ge 18$). General UEBA metric. |  **Retain in Primary Model** |
| **`weekend_login_count`** | Authentication | **None** | Calendar-based weekend flag (Saturday/Sunday). Fully observable. |  **Retain in Primary Model** |
| **`usb_connect_count`** | Device / USB | **None** | Raw hardware insertion count. No answer key data used. |  **Retain in Primary Model** |
| **`usb_disconnect_count`** | Device / USB | **None** | Raw hardware disconnection count. General exfiltration channel signal. |  **Retain in Primary Model** |
| **`unique_devices`** | Device / USB | **None** | Distinct machines with USB activity. Identifies roaming hardware usage. |  **Retain in Primary Model** |
| **`files_copied`** | File Activity | **None** | Daily volume of files copied to removable media. Observable physical activity. |  **Retain in Primary Model** |
| **`unique_files`** | File Activity | **None** | Count of distinct filenames. Does not inspect sensitive/malicious names. |  **Retain in Primary Model** |
| **`unique_file_types`** | File Activity | **None** | Count of distinct extensions (`.doc`, `.pdf`, `.zip`). Format diversity metric. |  **Retain in Primary Model** |
| **`emails_sent`** | Email | **None** | Outbound message count. General communication baseline. |  **Retain in Primary Model** |
| **`external_email_count`** | Email | **None** | Non-corporate recipient filter (`non-@dtaa.com`). Standard DLP rule. |  **Retain in Primary Model** |
| **`total_attachment_count`** | Email | **None** | Numerical sum of attachments. Observable payload volume. |  **Retain in Primary Model** |
| **`emails_with_attachments`** | Email | **None** | Attachment event frequency count. General behavior. |  **Retain in Primary Model** |
| **`after_hours_email_count`** | Email | **None** | Off-hours communication volume based on policy clock. |  **Retain in Primary Model** |
| **`large_email_count`** | Email | **None** | General byte size threshold ($> 50$ KB) with attachments. DLP threshold. |  **Retain in Primary Model** |
| **`web_request_count`** | HTTP / Web | **None** | Raw HTTP request count. Activity intensity measure. |  **Retain in Primary Model** |
| **`unique_domains`** | HTTP / Web | **None** | Distinct web domain count. Measures browsing diversity objectively. |  **Retain in Primary Model** |
| **`after_hours_web_count`** | HTTP / Web | **None** | Off-hours HTTP request volume based on policy clock. |  **Retain in Primary Model** |
| **`total_events`** | Composite | **None** | Mathematical sum of all daily activities across all 5 channels. |  **Retain in Primary Model** |
| **`job_search_visits`** | HTTP / Web | **Medium** | Hand-crafted list of 10 job portals matching CERT Scenario 2. | ⚠️ **Exclude from Primary; Keep for Secondary Experiment** |
| **`cloud_storage_visits`** | HTTP / Web | **High** | Explicitly checks `wikileaks.org` and `dropbox.com` (Scenario 1 & 5 targets). | ⚠️ **Exclude from Primary; Keep for Secondary Experiment** |

---

## 🎯 4. Proposed Model Feature Partitions

To keep the dataset intact while maintaining rigorous scientific validity, we define two explicit feature subsets for Phase 4:

### 1. **Primary Model Feature Set (20 Features - Pure Behavioral UEBA)**:
> Focuses exclusively on generalized behavioral anomalies (volume shifts, timing deviations, lateral movement, hardware access, and external sharing) **without** any domain keyword matching:
- `login_count`
- `unique_login_computers`
- `after_hours_login_count`
- `weekend_login_count`
- `usb_connect_count`
- `usb_disconnect_count`
- `unique_devices`
- `files_copied`
- `unique_files`
- `unique_file_types`
- `emails_sent`
- `external_email_count`
- `total_attachment_count`
- `emails_with_attachments`
- `after_hours_email_count`
- `large_email_count`
- `web_request_count`
- `unique_domains`
- `after_hours_web_count`
- `total_events`

### 2. **Secondary / Ablation Feature Set (22 Features - Scenario-Enriched)**:
> Includes all 20 primary features **plus** `job_search_visits` and `cloud_storage_visits`. 
> This will allow us to mathematically benchmark how much synthetic detection gain comes from attack-specific domain signatures vs. true unsupervised behavioral modeling.
