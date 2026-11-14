# SentinelAI — Dataset Specification & Ingestion Methodology

**Dataset**: CERT Insider Threat Test Dataset r4.2  
**Curator**: Carnegie Mellon University (CMU) Software Engineering Institute (SEI)  
**Target Scenario**: Enterprise Behavioral Insider Threat Detection  

---

## 1. Dataset Overview

The CERT Insider Threat Dataset is the de facto benchmark for academic and industrial research in user behavioral threat detection. Version **r4.2** is a densely populated synthetic generation consisting of 1,000 corporate employees executing simulated operational activities across an enterprise network.

| Attribute | Specification |
| :--- | :--- |
| **Dataset Release** | CERT r4.2 |
| **Monitored Employees** | 1,000 synthetic enterprise users |
| **Calendar Span** | 501 calendar days (January 2, 2010 to May 17, 2011) |
| **Raw Telemetry Logs** | ~135 Million discrete activity events |
| **Derived User-Day Vectors** | 330,452 aggregated observation rows |
| **Malicious Scenarios** | 3 predefined threat scenario types injected by CMU SEI |

---

## 2. Raw Telemetry Event Streams

The dataset originates as five distinct time-stamped CSV stream files:

1. **`logon.csv`**: Authentication events (`Logon`, `Logoff`) recording timestamp, user ID, workstation hostname, and session duration.
2. **`device.csv`**: Removable media interactions (`Connect`, `Disconnect`) recording timestamp, user ID, machine hostname, and unique device serial.
3. **`email.csv`**: Outbound and internal messages recording sender, recipients, timestamp, message size, and attachment counts.
4. **`http.csv`**: Proxy web request logs recording timestamp, user ID, machine hostname, and visited URL domains.
5. **`file.csv`**: Removable media file transfers recording timestamp, user ID, filename, extension, and transfer destination.

---

## 3. Behavioral Feature Engineering: User-Day Aggregation

Rather than training on raw, heterogeneous log records (which introduce timing jitter and sparsity), SentinelAI transforms continuous activity streams into **daily user behavioral profiles** (user-days):

- **Aggregation Window**: 00:00:00 to 23:59:59 local corporate time per user.
- **Dimensionality**: Exactly 20 behavioral features spanning the five telemetry domains.
- **Normalization**: Zero-imputation for inactive channels; RobustScaler scaling to dampen extreme outliers.

---

## 4. Target Leakage Audit & Feature Exclusion

A critical vulnerability in numerous published academic models is **target leakage** (or data contamination), where features directly reflect the synthetic threat scenario generator rather than realistic enterprise telemetry.

During our Phase 10 feature audit, two features were identified as high-risk leakage vectors:
1. `job_search_visits`: Frequency of visits to employment/recruiting portals.
2. `cloud_storage_visits`: Direct visits to unauthorized personal cloud storage.

In the synthetic CERT generator, these URL visits were injected almost exclusively during malicious exfiltration scenarios. In real enterprise environments, employees frequently browse career portals or legitimate personal cloud drives without malicious intent.

**Hardening Action**: Both `job_search_visits` and `cloud_storage_visits` were **permanently excluded** from the production model feature vector. The authoritative production vector contains only 20 volume, device, and timing features.

---

## 5. Epistemological Separation: Features vs. Ground Truth

In SentinelAI, training features and evaluation labels are strictly partitioned:

```
+-------------------------------------------------------------+
| RAW TELEMETRY (logon, device, email, http, file)            |
+-------------------------------------------------------------+
                              |
                              v [Feature Extraction]
+-------------------------------------------------------------+
| 20 PRODUCTION FEATURES (Clean user-day matrix)              |
| -> Provided to RobustScaler & Isolation Forest             |
+-------------------------------------------------------------+

                              vs.

+-------------------------------------------------------------+
| GROUND TRUTH LABELS (insiders.csv / answers/)               |
| -> NEVER seen by Isolation Forest during training           |
| -> Used ONLY post-hoc for holdout evaluation calculation   |
+-------------------------------------------------------------+
```

---

## 6. Real CERT vs. Simulated Data Separation

To ensure absolute integrity during demonstrations:
- **CERT Data**: Originates from the authoritative processed CERT r4.2 dataset. Alerts generated from CERT data are permanently tagged with `source: "CERT"` and `is_simulated: false`.
- **Simulator Data**: Synthesized dynamically by the threat simulator engine. All simulated alerts, cases, and logs are explicitly tagged with `source: "SIMULATOR"`, `is_simulated: true`, and user identifiers starting with `SIM_`.
- The system prevents simulated data from ever overwriting or corrupting historical CERT records.
