# SentinelAI — Phase 14A: Advanced Gemini AI Investigation Foundation

## 1. System Architecture & Objective
SentinelAI's AI Investigation Service provides automated, grounded narrative briefings and structured analytical guidance for Security Operations Center (SOC) analysts evaluating incident cases.

```
       ┌───────────────────────────────┐
       │   Isolation Forest (20 Feat)  │ ◄── Authoritative ML Anomaly Detector
       └──────────────┬────────────────┘
                      │ Flags Statistical Behavioral Outliers
                      ▼
       ┌───────────────────────────────┐
       │   SOC Incident Cases & Alerts │
       └──────────────┬────────────────┘
                      │
                      ▼
       ┌───────────────────────────────┐
       │  Structured Evidence Package  │ ◄── Sanitized, Factual, Context-Labeled
       └──────────────┬────────────────┘
                      │
                      ▼
       ┌───────────────────────────────┐
       │  Gemini Investigation Engine  │ ◄── "gemini-2.5-flash" (temp: 0.2)
       │  (or Deterministic Fallback)  │
       └──────────────┬────────────────┘
                      │
                      ▼
       ┌───────────────────────────────┐
       │  Grounded Investigation Brief │ ◄── JSON Schema Enforced
       └──────────────┬────────────────┘
                      │
                      ▼
       ┌───────────────────────────────┐
       │     SOC Analyst Review        │ ◄── Human Triage & Final Adjudication
       └───────────────────────────────┘
```

> **IMPORTANT PRINCIPLE:**
> **Gemini provides investigation assistance and explanation. Isolation Forest remains the primary anomaly detection model.**
>
> Gemini is **NOT** the primary detection engine, does not override Isolation Forest scores, cannot declare an individual criminally malicious, and is strictly prohibited from inventing evidence or motives.

---

## 2. Gemini Role & Prompt Rules

### Role
The system prompt explicitly assigns the persona:
`"You are SentinelAI's SOC investigation assistant."`

### Guardrails & Prompt Directives
1. **Zero Hallucination / Invention:** The assistant must never invent events, timestamps, IP addresses, files, commands, devices, or motives.
2. **Strict Factual Grounding:** Every insight must directly reference explicit feature deviations, alert counts, or user baseline statistics supplied in the evidence package.
3. **Measured, Objective Language:**
   - Use *"The behavioral model flagged..."* rather than *"The employee committed..."*
   - Use *"This activity is consistent with..."* rather than *"This proves..."*
4. **Distinction of Contexts:**
   - **Observed Telemetry:** Historical metrics and z-score deviations.
   - **Model Output:** Isolation Forest anomaly score and tree depth isolation.
   - **Analyst Notes:** Human notes (treated as external commentary, not objective telemetry).
   - **AI Inference:** Synthesized risk correlations and suggested next steps.
5. **Mandatory Evidence Gaps:** The model must explicitly identify what information is *missing* from the evidence package (e.g., process execution trees, badge access timestamps, email body contents).

---

## 3. Structured Evidence Package Schema
Raw CSVs, 15GB benchmark archives, credentials, and unrelated employee logs are never sent to Gemini. Telemetry is pre-aggregated into a structured, sanitized evidence dictionary:

```json
{
  "case": {
    "case_id": "CASE-20260920-0001",
    "title": "High-Risk After-Hours USB Transfer",
    "description": "Multiple abnormal removable media attachments detected.",
    "severity": "CRITICAL",
    "priority": "HIGH",
    "status": "OPEN",
    "source": "CERT",
    "telemetry_source_context": "Real CERT insider threat dataset benchmark telemetry."
  },
  "user": {
    "primary_user_id": "dlm0051",
    "all_affected_users": ["dlm0051"],
    "user_type": "CERT_ENTERPRISE_USER"
  },
  "correlated_alerts": [
    {
      "alert_id": "678e...",
      "date": "2011-04-18",
      "user_id": "dlm0051",
      "anomaly_score": 88.5,
      "severity": "CRITICAL",
      "status": "OPEN",
      "source": "CERT",
      "is_anomaly": true
    }
  ],
  "behavioral_features": {
    "usb_connect_count": {
      "observed_value": 7,
      "baseline_mean": 0.12,
      "baseline_std": 0.45,
      "z_score": 15.29,
      "direction": "ABOVE_BASELINE"
    }
  },
  "top_deviations": [
    {
      "feature": "usb_connect_count",
      "observed_value": 7,
      "baseline_mean": 0.12,
      "z_score": 15.29
    }
  ],
  "historical_context": {
    "total_historical_observations": 182,
    "total_historical_alerts": 3,
    "recent_risk_score": 82.4,
    "risk_tier": "HIGH"
  },
  "analyst_notes": [
    {
      "author_name": "Senior SOC Analyst",
      "author_role": "ANALYST",
      "created_at": "2026-09-20T21:40:00Z",
      "note_text": "Cross-checking employee badge access logs."
    }
  ],
  "existing_resolution": null
}
```

### Authoritative 20 Features
The package includes only the 20 authoritative production features:
1. `login_count`
2. `unique_login_computers`
3. `after_hours_login_count`
4. `weekend_login_count`
5. `usb_connect_count`
6. `usb_disconnect_count`
7. `unique_devices`
8. `files_copied`
9. `unique_files`
10. `unique_file_types`
11. `emails_sent`
12. `external_email_count`
13. `total_attachment_count`
14. `emails_with_attachments`
15. `after_hours_email_count`
16. `large_email_count`
17. `web_request_count`
18. `unique_domains`
19. `after_hours_web_count`
20. `total_events`

*Excluded leakage attributes (`job_search_visits`, `cloud_storage_visits`) are strictly forbidden and never included.*

---

## 4. Grounded Output JSON Schema
Gemini produces strictly validated structured JSON:

| Field | Type | Description |
| :--- | :--- | :--- |
| `incident_summary` | `string` | High-level factual executive summary of the case. |
| `what_happened` | `string` | Narrative description of observed events across alerts. |
| `ml_detection_explanation` | `string` | Explanation of how the Isolation Forest flagged the user-day. |
| `key_indicators` | `List[KeyIndicatorItem]` | List of feature, observed value, baseline mean, z-score, and interpretation. |
| `behavioral_story` | `string` | Chronological behavioral timeline of actions. |
| `possible_risk_categories` | `List[RiskCategoryItem]` | Potential risk tags (e.g. `unusual_removable_media_activity`) with supporting evidence and confidence. |
| `evidence_supporting_concern` | `List[string]` | Specific metrics that justify analyst triage. |
| `evidence_gaps` | `List[string]` | Explicitly missing data or telemetry. |
| `recommended_investigation_steps` | `List[string]` | Actionable investigative procedures for Tier 1/2 analysts. |
| `analyst_questions` | `List[string]` | Key questions to resolve during inquiry. |
| `confidence` | `float` (0.0 to 1.0) | Confidence in behavioral interpretation (NOT malice probability). |
| `disclaimer` | `string` | Mandatory advisory disclaimer regarding AI investigation assistance. |

---

## 5. Confidence Semantics
- **Valid Semantics:** The `confidence` metric represents how confident the AI service is in its **behavioral interpretation** based on the completeness, consistency, and statistical clarity of the supplied evidence.
- **Forbidden Semantics:** Confidence must **never** represent the probability that a user is guilty, hostile, or malicious. An anomaly score of 95/100 does not equal a 95% likelihood of treason or theft.

---

## 6. Deterministic Fallback Mode
If any of the following conditions occur:
- `GEMINI_API_KEY` is missing or unconfigured
- Network timeout or Google GenAI API connection failure
- Safety filters block output (`finish_reason: SAFETY`)
- Malformed JSON returned by LLM
- Pydantic schema validation error

The system **never crashes** and does not interrupt SOC operations. It seamlessly invokes `generate_case_fallback_brief()`, generating a deterministic, rule-based brief derived directly from empirical z-scores and heuristic risk groupings, with `is_fallback: True` and clear fallback disclaimers.

---

## 7. Caching & Regeneration
- **Persistence Collection:** `case_investigation_briefs` in MongoDB, indexed by `case_id` (unique) and `generated_at`.
- **Evidence Hash:** SHA-256 digest of canonical case parameters (case ID, severity, source, alert IDs, top deviations, and notes count).
- **Default Flow:** `POST /api/v1/cases/{case_id}/investigate` checks for existing brief. If present and not invalidated, returns cached brief (`cached: True`).
- **Force Regeneration:** Setting `force_regenerate=True` bypasses cache, calls Gemini or generates fresh brief, and updates MongoDB.

---

## 8. Data Source Integrity (CERT vs Simulator vs Mixed)
- **`CERT` Source:** Labeled as *"Real CERT insider threat dataset benchmark telemetry."*
- **`SIMULATOR` Source:** Labeled as *"Synthetic simulation telemetry (demonstration evaluation data; not real employee activity)."*
- **`MIXED` Source:** Labeled as *"Mixed evidence package containing both real CERT dataset telemetry and synthetic simulation data."*

The AI assistant adapts its narrative accordingly, ensuring evaluation runs are never confused with real enterprise employee incidents.

---

## 9. Security & Sanitization Controls
1. **Zero Secret Exposure:** Credentials, JWTs, API keys, MongoDB URLs, and authorization headers are never injected into prompts.
2. **Principle of Minimal Telemetry:** Only high-level mathematical feature summaries, z-scores, and alert metadata are sent.
3. **Role-Based Access Control (RBAC):**
   - `POST /cases/{case_id}/investigate`: Restricted to `ADMIN` and `ANALYST` roles.
   - `GET /cases/{case_id}/investigate`: Accessible to all authenticated users (including `VIEWER`) to review existing reports without initiating costly LLM generation.

---

## 10. Boundary: Knowledge vs. Telemetry Evidence (Phase 14B Separation)

With the introduction of the RAG Knowledge Base in Phase 14B, a strict architectural separation is enforced between **telemetry evidence** and **retrieved operational knowledge**:

| Dimension | Telemetry Evidence | RAG Knowledge Base |
|---|---|---|
| **Source** | CERT logs, simulation runs, Isolation Forest | SOC playbooks, security policies, incident runbooks |
| **Purpose** | Proves *what occurred* (behavioral anomalies) | Explains *how to triage, investigate, and remediate* |
| **Authority** | Empirical ground truth for anomaly scoring | Procedural context and remediation SOPs |
| **Inference Impact** | Feeds the 20-feature ML anomaly pipeline | Never alters Isolation Forest scores or feature vectors |
| **Evidence Weight** | May be cited as proof of anomalous behavior | **Cannot** be cited as evidence of malicious activity |

This architectural boundary guarantees that security policies and playbooks provide advisory guidance without contaminating statistical behavioral anomaly detection.

---

## 11. Grounded AI Investigation with RAG Context (Phase 14C)

Phase 14C integrates Phase 14B RAG retrieval directly into the Gemini case investigation workflow:
- **Telemetry & Knowledge Isolation:** Prompts use explicit XML-style delimiters (`<TELEMETRY_EVIDENCE>` and `<RETRIEVED_SECURITY_KNOWLEDGE>`).
- **Prompt Injection Defense Shield:** System prompt enforces untrusted reference handling, ignoring adversarial prompt injection attempts inside knowledge chunks.
- **Automated Theme Search:** Generates sanitized semantic search queries from observed feature deviations.
- **Citation Grounding Shield:** All citations returned by the AI are validated against actual retrieved chunks; hallucinated citations are automatically stripped.
- **Full Operational Resilience:** Uninterrupted deterministic fallback with enriched RAG playbook citations on LLM failures or network timeouts.

For complete implementation specifications, see [Grounded AI with RAG Context](file:///Users/madhavkansal/Documents/insider%20threat%20detection/docs/grounded_ai_rag.md).

---

## 12. Frontend SOC Investigation Interface (Phase 14D)

Phase 14D introduces the complete SOC Case Investigation UI into `CaseDetailPage.jsx`:
- **Epistemological Clarity:** Strict visual separation of Telemetry Evidence, ML Analysis, AI Narrative, RAG Security Knowledge, and Analyst Decisions.
- **Investigation Lifecycle:** State management for `NOT_GENERATED`, `GENERATING`, `GENERATED`, `FALLBACK`, and `FAILED` states.
- **Grounding Citations:** `KnowledgeSourceCard` components allow analysts to view referenced playbook excerpts directly within the dossier.
- **Analyst Advisory Guidance:** `InvestigationSteps` provides an interactive checklist for triage without performing automated endpoint remediation.
- **RBAC Enforcement:** `ADMIN` and `ANALYST` can trigger/regenerate investigations; `VIEWER` is restricted to read-only mode.

For complete frontend architecture and component specifications, see [Case Investigation UI](file:///Users/madhavkansal/Documents/insider%20threat%20detection/docs/case_investigation_ui.md).


