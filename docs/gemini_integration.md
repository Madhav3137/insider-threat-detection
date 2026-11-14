# Gemini AI Threat Reasoning & Natural-Language Incident Briefs

This document details the architectural design, security boundaries, schema specifications, and operational mechanics of the **Gemini AI Threat Reasoning Engine** integrated into the Insider Threat Detection Platform.

---

## 1. Architectural Role & Separation of Concerns

### Why Isolation Forest Remains the Primary Detector
In high-throughput, mission-critical security environments, anomaly detection and risk scoring must be **deterministic, reproducible, scalable, and computationally efficient**. 

| Criterion | Isolation Forest (ML Engine) | Large Language Models (Gemini AI) |
| :--- | :--- | :--- |
| **Primary Task** | Detects multivariate behavioral outliers across 330,000+ user-days. | Translates high-dimensional numerical deviations into natural language narratives. |
| **Determinism** | 100% deterministic mathematically (fixed decision trees). | Non-deterministic generation; prone to stylistic drift. |
| **Latency & Cost** | Sub-millisecond inference on local CPU; zero API cost. | Hundreds of milliseconds; metered token costs. |
| **Hallucination Risk** | Zero; operates strictly on matrix mathematics. | Possible if tasked with unsupervised detection without grounding. |
| **Authority** | **Primary Detection Authority**: Assigns anomaly score (0–100) and flag. | **Advisory Reasoning Only**: Cannot override, assign, or veto anomaly scores. |

> [!IMPORTANT]
> **Strict Architectural Rule:** Gemini **NEVER** detects anomalies, replaces Isolation Forest, assigns primary anomaly scores, or overrides ML decisions. Gemini's role is strictly limited to explaining already-detected anomalies to SOC analysts.

---

## 2. Input to Gemini (Data Minimization & Privacy)

Gemini receives **only structured numerical behavioral telemetry** computed by our feature engineering and anomaly detection pipeline.

### What is Sent
- `user_id`: Anonymized user identifier (e.g., `DLM0051`).
- `date`: Anomaly observation date (e.g., `2011-04-02`).
- `anomaly_score`: Normalized severity score (0–100) from the Isolation Forest.
- `top_deviations`: Array of behavioral metrics deviating significantly from the baseline, containing:
  - `feature`: Metric name (e.g., `weekend_login_count`).
  - `value`: Observed daily count.
  - `z_score`: Standard deviations from training baseline ($\sigma$).
  - `baseline_mean`: Population mean in training distribution.
- `features`: Daily summary metrics (e.g., total emails, files copied, USB connects).

### What is STRICTLY FORBIDDEN from being sent
- ❌ **No raw 15GB CERT dataset logs.**
- ❌ **No email bodies or message contents.**
- ❌ **No full file contents or file system paths.**
- ❌ **No web browsing payloads, query strings, or sensitive URLs.**
- ❌ **No user passwords, credentials, or PII.**

```json
{
  "user_id": "DLM0051",
  "date": "2011-04-02",
  "anomaly_score": 99.19,
  "model_version": "v1.0-primary-20feat",
  "deviations": [
    {
      "feature": "weekend_login_count",
      "value": 3.0,
      "z_score": 11.1,
      "baseline_mean": 0.04
    },
    {
      "feature": "after_hours_email_count",
      "value": 18.0,
      "z_score": 10.78,
      "baseline_mean": 0.51
    },
    {
      "feature": "files_copied",
      "value": 25.0,
      "z_score": 5.03,
      "baseline_mean": 1.36
    }
  ],
  "features": {
    "login_count": 3.0,
    "unique_login_computers": 2.0,
    "after_hours_login_count": 1.0,
    "weekend_login_count": 3.0,
    "usb_connect_count": 8.0,
    "usb_disconnect_count": 7.0,
    "files_copied": 25.0,
    "emails_sent": 18.0,
    "external_email_count": 11.0,
    "total_attachment_count": 17.0,
    "after_hours_email_count": 18.0,
    "web_request_count": 190.0,
    "total_events": 251.0
  }
}
```

---

## 3. Gemini Output Schema

The output is enforced via structured JSON schema:

```json
{
  "incident_summary": "High-level 1-2 sentence executive briefing of the anomaly.",
  "risk_explanation": "Detailed rationale connecting observed behavioral spikes to potential operational risks.",
  "key_indicators": [
    "Specific bulleted evidence points grounded in telemetry (e.g., Weekend logon spike +11.1σ)"
  ],
  "behavioral_story": "Chronological/contextual reconstruction explaining what the user did differently.",
  "possible_risk_categories": [
    "data_exfiltration",
    "after_hours_activity",
    "unusual_access"
  ],
  "recommended_investigation_steps": [
    "Step 1: Check host USB event logs on workstation PC-0042.",
    "Step 2: Inspect recipient domains of external emails sent on Saturday."
  ],
  "confidence": "high",
  "disclaimer": "This is an AI-generated investigation aid and does not establish malicious intent."
}
```

### Prohibited Language & Non-Accusatory Guardrails
Gemini is strictly prohibited from declaring guilt, malice, or intent. 
- **Prohibited:** "User DLM0051 is stealing company data", "Malicious employee", "Guilty of espionage".
- **Enforced:** "Anomalous behavior", "Elevated risk profile", "Unusual activity pattern", "Requires SOC analyst investigation", "Potential indicator of policy deviation".

---

## 4. Deterministic Local Fallback Engine

In zero-trust and resilient enterprise architectures, external cloud APIs must **never be single points of failure**. If the Gemini API is unreachable, the system automatically falls back to a deterministic, rule-based reasoning engine.

### Fallback Triggers
- `GEMINI_API_KEY` is unset or empty.
- Google GenAI API network timeout or connection reset.
- API rate limits (HTTP 429).
- Google GenAI returns invalid or non-parsable JSON.
- Google GenAI service outages (HTTP 5xx).

### Fallback Implementation
The fallback engine generates an identical JSON structure derived directly from top z-score deviations:
1. Categorizes risks dynamically based on feature names (e.g., `files_copied` -> `data_exfiltration`, `after_hours_login_count` -> `after_hours_activity`).
2. Synthesizes a factual, un-embellished summary and behavioral narrative.
3. Maps standard forensic checklists to the affected telemetry channels.
4. Returns `source: "fallback"` with `confidence: "medium"` and the standard non-accusatory disclaimer.

---

## 5. Security Considerations & Key Handling

1. **Environment Isolation**: The API key is loaded via `os.getenv("GEMINI_API_KEY")` into backend configuration (`backend/app/core/config.py`).
2. **Git Exclusion**: `.env` and all secret files are strictly excluded via `.gitignore`. A sanitized template exists in `.env.example`.
3. **No Frontend Leakage**: The Gemini API key is never exposed via FastAPI responses, error tracebacks, client-facing payloads, or logs.
4. **Prompt Injection Hardening**: All inputs to Gemini are typed numeric values or controlled categorical keys. No freeform user comments or external untrusted strings are formatted into the prompt.

---

## 6. Deduplication & Caching Mechanism

To minimize API latency and token consumption:
- Each incident explanation is cached using a deterministic key:
  $$\text{cache\_key} = \text{user\_id} + ":" + \text{date} + ":" + \text{model\_version}$$
- Example: `DLM0051:2011-04-02:v1.0-primary-20feat`
- If an analyst revisits an anomalous user-day, the cached `IncidentBrief` is served immediately with $O(1)$ lookup time.
- The interface is prepared for seamless drop-in persistence to MongoDB in Phase 6.

---

## 7. Example Incident Brief (Top Anomaly `DLM0051`)

Generated from actual anomaly record in `reports/top_anomalies.csv`:

### Telemetry Summary
- **User**: `DLM0051`
- **Date**: `2011-04-02` (Saturday)
- **Anomaly Score**: `99.19 / 100` (Rank 1 out of 45,460 test records)
- **Top Deviations**:
  - `weekend_login_count`: 3.0 (+11.10σ above baseline mean 0.04)
  - `after_hours_email_count`: 18.0 (+10.78σ above baseline mean 0.51)
  - `after_hours_web_count`: 50.0 (+5.51σ above baseline mean 5.21)
  - `files_copied`: 25.0 (+5.03σ above baseline mean 1.36)

### Generated Incident Brief Output

```json
{
  "incident_summary": "User DLM0051 exhibited extreme behavioral anomalies on 2011-04-02 with an anomaly severity score of 99.19/100, characterized by significant weekend activity, after-hours communications, and elevated file copy volume.",
  "risk_explanation": "Observed activity deviates significantly from historical baselines across multiple operational channels. Major statistical anomalies include weekend_login_count (+11.10σ), after_hours_email_count (+10.78σ), and files_copied (+5.03σ). Such coordinated off-hours data transfer and communication represent an elevated risk profile that warrants SOC analyst investigation.",
  "key_indicators": [
    "weekend_login_count reached 3.0 (+11.10σ above baseline mean 0.04)",
    "after_hours_email_count reached 18.0 (+10.78σ above baseline mean 0.51)",
    "after_hours_web_count reached 50.0 (+5.51σ above baseline mean 5.21)",
    "files_copied reached 25.0 (+5.03σ above baseline mean 1.36)"
  ],
  "behavioral_story": "During an uncharacteristic weekend session on 2011-04-02, user DLM0051 logged on multiple times, transmitted 18 after-hours emails (11 to external recipients with 17 total attachments), and copied 25 files across 8 removable USB connections while generating 190 web requests.",
  "possible_risk_categories": [
    "data_exfiltration",
    "after_hours_activity",
    "unusual_access"
  ],
  "recommended_investigation_steps": [
    "Verify whether weekend logon by DLM0051 on 2011-04-02 was authorized by line management.",
    "Correlate removable storage device serial numbers against the corporate hardware asset registry.",
    "Examine recipient email domains and attachment hashes for the 18 after-hours emails transmitted.",
    "Inspect web proxy logs for the 50 after-hours requests to detect potential upload destinations."
  ],
  "confidence": "high",
  "disclaimer": "This is an AI-generated investigation aid and does not establish malicious intent."
}
```
