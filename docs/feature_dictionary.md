# SentinelAI — Authoritative Behavioral Feature Dictionary

**System**: SentinelAI Insider Threat Detection & Behavioral Analytics  
**Schema Status**: Authoritative 20-Feature Production Schema (Frozen)  
**Input Shape**: Vector of exactly 20 numerical values per user-day  

---

## Overview

This dictionary documents the **20 authoritative production behavioral features** extracted from daily enterprise telemetry (CERT Insider Threat Dataset r4.2) and used as inputs to the production Isolation Forest model (`models/isolation_forest_primary.joblib`) and RobustScaler preprocessor (`models/scaler.joblib`).

Every feature represents an aggregated, daily behavioral metric for a single employee during a 24-hour window (00:00:00 to 23:59:59 local time).

---

## 🔑 Index Identifiers (Non-Feature Metadata)

- `user_id` (str): Unique organizational employee identifier (e.g. `ACM2278`, `SIM_EMP_9012`).
- `date` (str): Calendar date of observed telemetry in ISO format (`YYYY-MM-DD`).

---

## 🛡️ The Authoritative 20 Production Features

### 1. Authentication & Logon Telemetry (`logon.csv`)

| # | Feature Name | Data Type | Description | Operational Significance |
| :- | :--- | :--- | :--- | :--- |
| 1 | `login_count` | Integer | Total successful workstation logon events initiated by the user on that date. | Baseline work frequency; bursts indicate automated scripts or session instability. |
| 2 | `unique_login_computers` | Integer | Count of distinct physical workstations accessed by the user during the day. | Detects lateral movement and credential theft across unauthorized terminals. |
| 3 | `after_hours_login_count` | Integer | Number of successful logons occurring outside standard hours (< 08:00 or $\ge$ 18:00). | Primary off-hours evasion indicator (operating when physical supervision is absent). |
| 4 | `weekend_login_count` | Integer | Number of successful logins occurring on Saturday or Sunday. | Identifies off-schedule facility or remote access when office security posture is lowered. |

### 2. Removable Media & Device Telemetry (`device.csv`)

| # | Feature Name | Data Type | Description | Operational Significance |
| :- | :--- | :--- | :--- | :--- |
| 5 | `usb_connect_count` | Integer | Total count of removable mass storage drive connection events. | Hardware exfiltration vector; uncharacteristic spikes indicate physical media insertion. |
| 6 | `usb_disconnect_count` | Integer | Total count of removable drive disconnection events. | Complements connect events; disconnect discrepancies highlight rapid drive swapping. |
| 7 | `unique_devices` | Integer | Number of distinct workstations where the user plugged in a removable media device. | Flags roaming hardware exploitation across multiple endpoints. |

### 3. Removable Media File Transfer Telemetry (`file.csv`)

| # | Feature Name | Data Type | Description | Operational Significance |
| :- | :--- | :--- | :--- | :--- |
| 8 | `files_copied` | Integer | Total number of files written to removable storage media on that date. | Direct quantitative measure of local data harvesting and mass document copying. |
| 9 | `unique_files` | Integer | Number of distinct filenames written to removable media. | Distinguishes repeated edits of a single file from harvesting of diverse documents. |
| 10 | `unique_file_types` | Integer | Count of distinct file extensions (.pdf, .docx, .zip, etc.) copied to external storage. | Detects multi-format data hoarding or staging of archive toolkits. |

### 4. Email Communication Telemetry (`email.csv`)

| # | Feature Name | Data Type | Description | Operational Significance |
| :- | :--- | :--- | :--- | :--- |
| 11 | `emails_sent` | Integer | Total count of outbound messages sent by the user. | Outbound communication volume baseline. |
| 12 | `external_email_count` | Integer | Number of sent emails containing $\ge 1$ recipient outside the corporate domain. | High-signal electronic data exfiltration indicator (sending data to personal/competitor addresses). |
| 13 | `total_attachment_count` | Integer | Cumulative number of file attachments across all emails sent on that date. | Volume of outbound binary files and document packages sent via messaging. |
| 14 | `emails_with_attachments` | Integer | Number of sent messages that contained one or more attachments. | Flags users who typically send plain text suddenly transmitting file payloads. |
| 15 | `after_hours_email_count` | Integer | Number of emails dispatched outside normal working hours (< 08:00 or $\ge$ 18:00). | Covert communication channels and late-night exfiltration attempts. |
| 16 | `large_email_count` | Integer | Number of sent emails with attachments exceeding 50 KB in message body size. | Identifies bulk document leaks, source code archives, and large database dumps. |

### 5. HTTP & Proxy Web Browsing Telemetry (`http.csv`)

| # | Feature Name | Data Type | Description | Operational Significance |
| :- | :--- | :--- | :--- | :--- |
| 17 | `web_request_count` | Integer | Total count of HTTP/HTTPS requests recorded through the corporate proxy. | Measures employee internet utilization and automated scraping/browsing bursts. |
| 18 | `unique_domains` | Integer | Number of distinct web host domains visited during the day. | Measures browsing diversity; sudden spikes indicate reconnaissance or command-and-control search. |
| 19 | `after_hours_web_count` | Integer | Number of web requests initiated outside corporate working hours. | Identifies unmonitored browsing activity when fewer staff are present. |

### 6. Composite Telemetry Volume

| # | Feature Name | Data Type | Description | Operational Significance |
| :- | :--- | :--- | :--- | :--- |
| 20 | `total_events` | Integer | Grand total of all monitored security telemetry events across all five channels. | Macro indicator of digital activity level; serves as an intensity scaler across channels. |

---

## 🚫 Excluded Leakage-Risk Features (NOT in Production Model)

During the Phase 10 feature audit, the following two features were evaluated and **permanently excluded** from the production model feature vector to eliminate target leakage:

### 1. `job_search_visits`
- **Description**: Web requests to employment boards (`indeed.com`, `monster.com`, `linkedin.com`).
- **Reason for Exclusion**: In the synthetic CERT generator, job search visits were injected almost exclusively into malicious scenario profiles. In real enterprise environments, employees browse job boards without being malicious insiders. Retaining this feature created artificial target leakage and model bias.

### 2. `cloud_storage_visits`
- **Description**: Web requests to personal cloud storage or leak sites (`dropbox.com`, `drive.google.com`, `wikileaks.org`).
- **Reason for Exclusion**: Direct proxy destination filtering is a static firewall rule rather than a behavioral anomaly signal. Retaining it caused the model to overfit on specific vendor URLs rather than learning generalized behavioral deviations.

---

## 📋 Exact Feature Vector Ordering (Array Index 0 - 19)

Any inference payload or vector submitted to the model must follow this exact order:

```python
PRODUCTION_FEATURE_NAMES = [
    "login_count",               # Index 0
    "unique_login_computers",    # Index 1
    "after_hours_login_count",   # Index 2
    "weekend_login_count",       # Index 3
    "usb_connect_count",         # Index 4
    "usb_disconnect_count",      # Index 5
    "unique_devices",            # Index 6
    "files_copied",              # Index 7
    "unique_files",              # Index 8
    "unique_file_types",         # Index 9
    "emails_sent",               # Index 10
    "external_email_count",      # Index 11
    "total_attachment_count",    # Index 12
    "emails_with_attachments",   # Index 13
    "after_hours_email_count",   # Index 14
    "large_email_count",         # Index 15
    "web_request_count",         # Index 16
    "unique_domains",            # Index 17
    "after_hours_web_count",     # Index 18
    "total_events",              # Index 19
]
```
