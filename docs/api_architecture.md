# API Architecture & Request Flow Documentation

This document outlines the production architecture, data models, persistence design, and end-to-end request flow for the **AI-Based Insider Threat Detection & Behavioral Analytics System** backend.

---

## 1. End-to-End Architecture & Request Flow

The system coordinates unsupervised ML outlier detection, asynchronous document persistence, multi-attribute filtering, and LLM threat reasoning.

```mermaid
flowchart TD
    subgraph Client ["Client Layer (SOC Analyst)"]
        UI["React Dashboard (Vite + Tailwind)"]
    end

    subgraph Gateway ["API Gateway (FastAPI)"]
        API["FastAPI /api/v1 Routes"]
        CORS["CORS Middleware (Origins: 5173, 3000)"]
        ERR["Sanitized Error Handlers"]
    end

    subgraph Services ["Core Services Layer"]
        DS["Detection Service (app/services/detection_service.py)"]
        AS["Alert Service (app/services/alert_service.py)"]
        GS["Gemini AI Service (app/services/gemini_service.py)"]
    end

    subgraph ML ["Machine Learning Engine"]
        IF["Isolation Forest Primary Model (models/isolation_forest_primary.joblib)"]
        PRED["InsiderThreatPredictor (app/ml/predict.py)"]
        META["Model Metadata & Baseline Stats (models/model_metadata.json)"]
    end

    subgraph Database ["Persistence Layer (MongoDB)"]
        MDB[("MongoDB 7.0 (insider_threat)")]
        COL1["anomaly_alerts"]
        COL2["incident_briefs"]
        COL3["user_day_features"]
        COL4["users"]
    end

    subgraph AI ["Threat Reasoning Layer"]
        GEMINI["Google Gemini 2.5 Flash API"]
        FB["Deterministic Local Fallback Generator"]
    end

    UI -->|REST API Requests| CORS
    CORS --> API
    API --> ERR

    %% Inference Flow
    API -->|POST /detection/predict| DS
    DS --> PRED
    PRED --> IF
    PRED --> META
    PRED -->|0-100 Severity + Deviations| DS
    DS -->|Inference Result| API

    %% Alert Management Flow
    API -->|GET /alerts, PATCH /status| AS
    AS --> COL1
    COL1 --> MDB

    %% AI Explanation Flow
    API -->|POST /alerts/{id}/explain| AS
    AS -->|1. Fetch Alert & Deviations| COL1
    AS -->|2. Structured Telemetry Only| GS
    GS -->|3. Generate Reasoning| GEMINI
    GEMINI -.->|If API Failure/Rate Limit/No Key| FB
    GS -->|4. Structured Incident Brief| AS
    AS -->|5. Store Brief| COL2
    AS -->|6. Update Alert| COL1
    AS -->|7. Return Response| UI
```

---

## 2. API Endpoints Specification

All endpoints are prefixed with `/api/v1` and expose interactive documentation via:
- **Swagger UI**: `/docs`
- **ReDoc**: `/redoc`
- **OpenAPI Schema**: `/openapi.json`

### System & Health Endpoints

| Method | Path | Description | Response Model |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/health` | System health, model readiness, MongoDB connectivity, and Gemini key status. | `HealthResponse` |
| `GET` | `/` | Root status with links to documentation and API prefix. | `JSON` |

#### `GET /api/v1/health` Example:
```json
{
  "status": "healthy",
  "ml_model": true,
  "mongodb": true,
  "gemini": true,
  "gemini_configured": true,
  "version": "0.1.0",
  "timestamp": "2026-09-18T00:27:56.007Z"
}
```

---

### Machine Learning & Detection Endpoints

| Method | Path | Description | Response Model |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/model/info` | Isolation Forest parameters, 20 feature names, score calibration bounds, and training dates. | `ModelInfoResponse` |
| `POST` | `/api/v1/detection/predict` | Scores a user-day against the behavioral baseline and returns 0–100 severity + z-score deviations. | `DetectionPredictResponse` |

#### `POST /api/v1/detection/predict` Request:
```json
{
  "user_id": "ACM2278",
  "date": "2011-04-10",
  "features": {
    "login_count": 3.0,
    "unique_login_computers": 2.0,
    "weekend_login_count": 3.0,
    "files_copied": 35.0,
    "after_hours_email_count": 14.0
  }
}
```

#### `POST /api/v1/detection/predict` Response:
```json
{
  "user_id": "ACM2278",
  "date": "2011-04-10",
  "anomaly_score": 88.42,
  "is_anomaly": true,
  "severity": "HIGH",
  "deviations": [
    {
      "feature": "weekend_login_count",
      "value": 3.0,
      "z_score": 11.1,
      "baseline_mean": 0.04,
      "anomaly_signal": "HIGH"
    },
    {
      "feature": "files_copied",
      "value": 35.0,
      "z_score": 7.18,
      "baseline_mean": 1.36,
      "anomaly_signal": "HIGH"
    }
  ],
  "model_version": "v1.0-primary-20feat"
}
```

---

### Alert Management Endpoints

| Method | Path | Description | Query / Body Params | Response Model |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/alerts` | Paginated alerts with multi-attribute filtering. | `status`, `severity`, `user_id`, `start_date`, `end_date`, `page`, `limit` | `AlertListResponse` |
| `GET` | `/api/v1/alerts/stats` | Aggregate metrics (totals, status breakdowns, severity distribution, timeline). | None | `AlertStatsResponse` |
| `GET` | `/api/v1/alerts/{alert_id}` | Detailed telemetry and cached incident brief for a single alert. | `alert_id` (path) | `AlertSchema` |
| `PATCH` | `/api/v1/alerts/{alert_id}/status` | Updates alert status (`OPEN`, `INVESTIGATING`, `RESOLVED`, `FALSE_POSITIVE`). | `{"status": "..."}` | `AlertSchema` |
| `POST` | `/api/v1/alerts/{alert_id}/explain` | Triggers Gemini AI reasoning for an existing alert, persists the brief, and returns it. | `alert_id` (path) | `ExplainResponse` |

#### `GET /api/v1/alerts/stats` Example:
```json
{
  "total_alerts": 50,
  "open_alerts": 49,
  "investigating_alerts": 1,
  "resolved_alerts": 0,
  "false_positives": 0,
  "high_severity": 50,
  "medium_severity": 0,
  "low_severity": 0,
  "alerts_by_date": [
    {"date": "2011-03-04", "count": 1},
    {"date": "2011-04-02", "count": 1}
  ]
}
```

---

### Standalone AI Reasoning Endpoints

| Method | Path | Description | Response Model |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/ai/explain` | Directly explain an anomalous incident from ad-hoc telemetry. | `ExplainResponse` |

---

## 3. Persistence & MongoDB Collections

### Database: `insider_threat`

#### 1. Collection: `anomaly_alerts`
Primary collection powering SOC alert queues and triage workflows.
- **Indexes**:
  - `uniq_alert_user_date_model` (Unique compound): `(user_id: 1, date: 1, model_version: 1)`
  - `idx_alert_user_id`: `user_id: 1`
  - `idx_alert_date`: `date: 1`
  - `idx_alert_score`: `anomaly_score: -1`
  - `idx_alert_severity`: `severity: 1`
  - `idx_alert_status`: `status: 1`
  - `idx_alert_created_at`: `created_at: -1`

#### 2. Collection: `incident_briefs`
Stores structured narratives generated by Gemini AI.
- **Indexes**:
  - `uniq_brief_user_date_model` (Unique compound): `(user_id: 1, date: 1, model_version: 1)`

#### 3. Collection: `user_day_features`
Stores precomputed behavioral features.
- **Indexes**:
  - `uniq_user_day_features` (Unique compound): `(user_id: 1, date: 1)`

#### 4. Collection: `users`
Employee identity records and organizational metadata.
- **Indexes**:
  - `uniq_user_id` (Unique): `user_id: 1`

---

## 4. Security & Error Handling Guarantees

1. **Information Leakage Prevention**:
   - Generic 500 error handlers intercept unhandled exceptions and mask Python tracebacks, database connection strings, and local file paths.
   - Secrets (`GEMINI_API_KEY`, `MONGODB_URI`) are loaded exclusively through environment variables and never logged or exposed in HTTP responses.
2. **CORS Restrictions**:
   - Allowed origins are explicitly restricted to authorized local dev environments: `http://localhost:5173` and `http://localhost:3000`.
3. **Graceful Offline Degradation**:
   - If MongoDB is unreachable, the API boots safely, sets `mongodb: false` in `/health`, and database routes return clean HTTP 503 Service Unavailable responses instead of throwing unhandled crashes.
4. **Non-Accusatory Terminology**:
   - AI and ML layers strictly classify telemetry as *deviations*, *anomalies*, or *elevated risk*, avoiding definitive accusations of guilt or malicious intent.
