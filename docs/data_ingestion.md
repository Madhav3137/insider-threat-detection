# CERT Telemetry Ingestion & Batch Threat Detection

## 1. Overview & Architecture

The **SentinelAI Real CERT Ingestion & Batch Detection System** enables security analysts to upload and process real-world insider threat behavioral telemetry from the Carnegie Mellon University (CERT) Insider Threat Test Dataset Release 4.2.

The system ingests raw multi-gigabyte or sample event logs, validates schemas without risking memory exhaustion, maps events to the exact 20 production behavioral features, normalizes features via the pre-trained `RobustScaler`, and executes inference using the primary `IsolationForest` model. Anomalous activities are flagged and idempotently persisted to MongoDB as security alerts with `source = "CERT_INGESTION"`.

```
┌───────────────────────────┐
│   CERT Telemetry CSVs     │  (logon.csv, device.csv, file.csv, email.csv, http.csv)
└─────────────┬─────────────┘
              │  POST /api/v1/ingestion/upload
              ▼
┌───────────────────────────┐
│  Validation & Sanitization│  (Extension check, path traversal prevention, header schema verification)
└─────────────┬─────────────┘
              │  POST /api/v1/ingestion/{id}/process
              ▼
┌───────────────────────────┐
│ Feature Engineering Stream │  (Reuses app.ml.preprocessing utilities: dates, users, domains, ext)
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│ Exact 20 Production Feats │  (login_count, usb_connects, files_copied, external_emails, total_events, ...)
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│   RobustScaler & Model    │  (models/scaler.joblib & models/isolation_forest_primary.joblib)
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│ Anomaly Scoring & Severity│  (Calibrated 0-100 severity index & feature deviation explanation)
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│ Alert Creation & SOC Sync │  (source="CERT_INGESTION", is_simulated=false, user_type="CERT")
└───────────────────────────┘
```

---

## 2. Supported CERT Files & Schema Requirements

The ingestion service validates all incoming CSV files against the canonical CERT r4.2 schema before accepting them:

| File Type | Canonical Name | Purpose | Required Columns |
| :--- | :--- | :--- | :--- |
| **Authentication** | `logon.csv` | Tracks workstation logons, logoffs, nocturnal sessions, and unique PCs. | `date`, `user`, `pc`, `activity` |
| **Removable Media** | `device.csv` | Tracks USB drive connects, disconnects, and unauthorized machine attachments. | `date`, `user`, `pc`, `activity` |
| **File Operations** | `file.csv` | Tracks files transferred to removable media and unique file extensions. | `date`, `user`, `pc`, `filename` |
| **Email Traffic** | `email.csv` | Tracks internal/external emails, attachments, after-hours sends, and large payloads. | `date`, `user`, `to` (plus `size`, `attachments` if available) |
| **Web Browsing** | `http.csv` | Tracks web request volume, distinct domains, after-hours browsing, and file drops. | `date`, `user`, `url` |

*Note: Heavy freeform text and binary content columns (e.g. `content` in `file.csv`, `http.csv`, and `email.csv`) are safely skipped during ingestion to optimize memory and disk usage.*

---

## 3. The 20 Production Behavioral Features

Feature engineering maps telemetry directly to the exact 20 production features calibrated during model training:

1. `login_count`: Total successful logon events.
2. `unique_login_computers`: Distinct physical workstations accessed.
3. `after_hours_login_count`: Logons outside normal business hours (<08:00 or ≥18:00).
4. `weekend_login_count`: Logons occurring on Saturday or Sunday.
5. `usb_connect_count`: USB flash drive / external device insertion events.
6. `usb_disconnect_count`: USB removal events.
7. `unique_devices`: Number of unique PCs where USB drives were attached.
8. `files_copied`: Number of file operations onto removable drives.
9. `unique_files`: Count of distinct filenames manipulated.
10. `unique_file_types`: Count of distinct file extensions (e.g., `.docx`, `.zip`, `.exe`).
11. `emails_sent`: Total outbound email messages transmitted.
12. `external_email_count`: Emails sent to non-corporate recipients (non-`@dtaa.com`).
13. `total_attachment_count`: Cumulative number of files attached to outbound messages.
14. `emails_with_attachments`: Number of emails containing one or more attachments.
15. `after_hours_email_count`: Outbound communications sent outside standard hours.
16. `large_email_count`: Emails with attachments exceeding 50 KB in total size.
17. `web_request_count`: Total HTTP/HTTPS network requests initiated.
18. `unique_domains`: Distinct second-level web domains contacted.
19. `after_hours_web_count`: Web requests performed during nocturnal hours.
20. `total_events`: Composite activity metric aggregating all observed actions.

---

## 4. Machine Learning & Inference Pipeline

1. **Scale-Invariant Input Vector**: Extracted 20-feature user-day profiles are passed directly to `IsolationForest` (decision trees are scale-invariant; `models/scaler.joblib` is retained for auxiliary baseline/distance diagnostics).
2. **Isolation Forest Evaluation**:
   - Model artifact: `models/isolation_forest_primary.joblib`.
   - Algorithm: Unsupervised `IsolationForest(n_estimators=200, contamination=0.015, random_state=42)`.
   - Decision function: $s(x) = -\text{score\_samples}(X)$.
   - Normalized 0–100 Anomaly Severity Index:
     $$\text{Score} = \text{clip}\left(\frac{s(x) - s_{\min}}{s_{\max} - s_{\min}} \times 100,\, 0,\, 100\right)$$
     where $s_{\min} = 0.343017$ and $s_{\max} = 0.772058$.
3. **Severity Mapping**:
   - `CRITICAL`: Anomaly score $\ge 90.0$
   - `HIGH`: Anomaly score $\ge 75.0$
   - `MEDIUM`: Anomaly score $\ge 50.0$
   - `LOW`: Anomaly score $< 50.0$
4. **Behavioral Deviation Analysis**: Each observation is statistically evaluated against the baseline population distributions ($\mu$, $\sigma$, $p_{95}$) to explain why the user was flagged.

---

## 5. Data Isolation & Idempotency

- **Source Separation**:
  - Real CERT alerts: `source = "CERT_INGESTION"`, `is_simulated = false`, `user_type = "CERT"`.
  - Simulator alerts: `source = "SIMULATOR"`, `is_simulated = true`, `user_type = "SIMULATED"`.
  - Simulation resets only remove alerts where `is_simulated = true` or `user_type = "SIMULATED"`. Production CERT alerts are never affected.
- **Idempotent Upsert**:
  - Uniqueness key in MongoDB `anomaly_alerts`: `(user_id, date, model_version, source)`.
  - Executing detection multiple times on the same telemetry updates existing records without creating duplicates.

---

## 6. Security Controls

- **Path Traversal Protection**: Uploaded filenames are sanitized (`os.path.basename` and regex stripping). Directory separators (`/`, `\`) and `..` sequences are strictly prohibited.
- **Upload Isolation**: Files are stored in `backend/data/uploads/` outside any public or frontend static paths.
- **Header & Format Validation**: Non-CSV files, malformed syntax, or files missing required schema columns are rejected with HTTP 400.
- **Raw Telemetry Storage**: Raw CSV lines are **never** stored in MongoDB to prevent database bloat and unauthorized exposure of raw employee telemetry. Only aggregated metadata, jobs, and alerts are persisted.
- **RBAC Authentication**:
  - `ADMIN`: Full access (Upload, Run Detection, View Jobs).
  - `ANALYST`: Full access (Upload, Run Detection, View Jobs).
  - `VIEWER`: Read-only (Can view jobs and alert queues; cannot upload or trigger detection).

---

## 7. API Reference

### `POST /api/v1/ingestion/upload`
Uploads and validates a CERT CSV telemetry file.
- **Authorization**: Bearer token (`ADMIN`, `ANALYST`)
- **Content-Type**: `multipart/form-data` or `text/csv`
- **Response**: `201 Created`
```json
{
  "success": true,
  "message": "Successfully ingested and validated 'logon.csv' (45 rows).",
  "job": {
    "ingestion_id": "ING_A1B2C3D4E5",
    "filename": "logon.csv",
    "file_type": "logon",
    "file_size": 2840,
    "rows_processed": 45,
    "users_discovered": 1,
    "date_range": {
      "start": "2010-01-05",
      "end": "2010-01-05"
    },
    "status": "COMPLETED",
    "created_at": "2026-09-20T13:20:00Z",
    "error": null
  }
}
```

### `GET /api/v1/ingestion/jobs`
Lists historical telemetry ingestion jobs.
- **Authorization**: Bearer token (`ADMIN`, `ANALYST`, `VIEWER`)
- **Query Parameters**: `limit` (default: 50)

### `GET /api/v1/ingestion/jobs/{ingestion_id}`
Retrieves metadata for a specific ingestion job.

### `POST /api/v1/ingestion/{ingestion_id}/process`
Triggers batch threat detection on an ingested telemetry file.
- **Authorization**: Bearer token (`ADMIN`, `ANALYST`)
- **Response**: `200 OK`
```json
{
  "success": true,
  "message": "Batch detection finished: 1 anomalies identified across 1 user-days.",
  "job": {
    "detection_id": "DET_F87E45DDA3",
    "ingestion_id": "ING_A1B2C3D4E5",
    "status": "COMPLETED",
    "records_processed": 45,
    "observations_processed": 1,
    "users_processed": 1,
    "anomalies_detected": 1,
    "start_time": "2026-09-20T13:20:05Z",
    "completion_time": "2026-09-20T13:20:06Z",
    "error": null
  },
  "alerts_created": 1
}
```

### `GET /api/v1/ingestion/detection/jobs`
Lists historical batch detection runs.

### `GET /api/v1/ingestion/detection/jobs/{detection_id}`
Retrieves details for a specific batch detection run.
