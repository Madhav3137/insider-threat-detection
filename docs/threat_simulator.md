# SentinelAI Real-Time Threat Simulator & Live Detection Architecture

> [!IMPORTANT]
> **Synthetic Telemetry Notice**:
> *"Simulation data is synthetic and is used only to demonstrate the production detection pipeline."*

---

## 1. Why Simulation is Needed

In enterprise Security Operations Centers (SOCs), insider threat detection models cannot be validated solely through static historical datasets or batch offline runs. Security analysts, system auditors, and SOC engineers require:
1. **Live Interactive Validation**: Demonstrating in real time how anomalous telemetry flows through the pipeline and triggers defensive thresholds.
2. **Behavioral Contrast Testing**: Observing the distinction in model response between baseline working-hour activities and subtle or compound threat vectors.
3. **Analyst Workflow Training**: Enabling analysts to practice triaging alerts and generating AI-guided incident investigation briefs without tampering with sensitive production telemetry.
4. **Zero Risk to Production Data**: Providing a segregated, synthetic playground tagged with `user_type: "SIMULATED"` and `is_simulated: true` that can be safely reset at any time without impacting real CERT benchmark data.

---

## 2. Architecture & Data Flow

The simulation layer strictly interfaces with the production machine learning pipeline without introducing secondary models or mock scoring functions:

```
+-------------------------------------------------------------+
|               Synthetic Behavioral Events                   |
| (LOGIN, USB_CONNECT, USB_DISCONNECT, FILE_COPY, EMAIL, WEB) |
+-------------------------------------------------------------+
                              |
                              v
+-------------------------------------------------------------+
|              Deterministic Feature Aggregation              |
|        (Exact 20 production features in identical schema)   |
+-------------------------------------------------------------+
                              |
                              v
+-------------------------------------------------------------+
|         Existing InsiderThreatPredictor (Production)        |
|          Isolation Forest Primary Behavioral Model          |
+-------------------------------------------------------------+
                              |
                              v
+-------------------------------------------------------------+
|        Model Output: Anomaly Score (0-100), Verdict,        |
|             Severity (SOC Tier), & Deviations (Z-score)     |
+-------------------------------------------------------------+
                              |
            +-----------------+-----------------+
            | (If is_anomaly == True)           |
            v                                   v
+------------------------+          +-------------------------+
|   Existing AlertService|          | Interactive React UI    |
|   Persists Alert into  |          | Timeline, Feature Grid, |
|   MongoDB (Simulated)  |          | & Deviation Breakdown   |
+------------------------+          +-------------------------+
            |                                   |
            v                                   v
+------------------------+          +-------------------------+
| Gemini Threat Explainer| <------- | "Generate AI Brief"     |
| Incident Investigation |          | (POST /alerts/id/explain|
+------------------------+          +-------------------------+
```

---

## 3. Simulated Scenarios

The simulator provides 4 standard operational scenarios:

| Scenario | Identifier | Key Behavioral Signatures | Expected Detection Response |
| :--- | :--- | :--- | :--- |
| **Normal Employee** | `normal_employee` | 9-to-5 login, 1 workstation, 0 USB, low email volume, baseline web traffic | Low anomaly score (typically 8–20/100); categorized as `LOW` severity and normal baseline. |
| **After-Hours Activity** | `after_hours_activity` | Late-night logins (11 PM, 1 AM, 3 AM), 12+ nocturnal emails, 65+ night web requests | Elevated score (50–65/100); evaluates temporal anomaly sensitivity. |
| **USB / Data Copy** | `usb_data_copy` | Multiple USB devices connected/disconnected, 35+ unique files copied across 7 formats | Elevated score (55–70/100); reflects removable storage and mass stage-and-copy behavior. |
| **Multi-Action Insider Risk** | `multi_action_risk` | Weekend logins across multiple PCs, USB drives, 45+ bulk files, external emails with large attachments, late-night file hosting visits | High to Critical severity (80–100/100); triggers official anomaly classification and alert creation. |

---

## 4. Synthetic Event Schema

All events are formatted with standard telemetry headers:

```json
{
  "event_id": "EVT_7c9a2f1b",
  "user_id": "SIM_USER_001",
  "timestamp": "2026-09-18T09:02:15Z",
  "event_type": "LOGIN",
  "metadata": {
    "pc": "PC-1021",
    "after_hours": false,
    "weekend": false
  }
}
```

Supported event types and metadata:
- `LOGIN`: `pc`, `after_hours` (boolean), `weekend` (boolean)
- `USB_CONNECT`: `device_id`, `pc`
- `USB_DISCONNECT`: `device_id`, `pc`
- `FILE_COPY`: `filename`, `file_type` (extension), `size_bytes`
- `EMAIL`: `is_external` (boolean), `attachment_count` (int), `size_bytes` (int), `after_hours` (boolean)
- `WEB_REQUEST`: `domain`, `after_hours` (boolean)

---

## 5. Exact 20-Feature Aggregation Pipeline

Events are aggregated into the exact 20 features expected by the trained Isolation Forest:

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

---

## 6. Isolation Forest Integration & Scoring

1. The aggregated 20-element vector is passed to `detection_service.predict_user_day()`.
2. The production model calculates the raw path brevity isolation score: `-score_samples(X)`.
3. The normalized anomaly severity index is computed using empirical calibration bounds:
   $$\text{anomaly\_score} = \text{clip}\left(\frac{\text{raw\_score} - s_{\min}}{s_{\max} - s_{\min}} \times 100, 0, 100\right)$$
4. SOC Severity is mapped via production thresholds:
   - $\ge 90$: `CRITICAL`
   - $\ge 75$: `HIGH`
   - $\ge 50$: `MEDIUM`
   - $< 50$: `LOW`
5. Empirical deviations are calculated as standard deviations ($Z$-score) against the CERT training population mean.

---

## 7. Alert Creation & Gemini AI Incident Investigation

1. **Automatic Alert Creation**:
   When the model flags an event sequence as an anomaly (`is_anomaly: true`), `alert_service.create_alert()` is invoked with:
   - `user_id`: `SIM_USER_xxx`
   - `is_simulated`: `true`
   - `user_type`: `"SIMULATED"`
   - `scenario`: scenario key
   - `features`, `behavioral_deviations`, `anomaly_score`, `severity`
2. **Gemini AI Investigation Flow**:
   - The frontend triggers `POST /api/v1/alerts/{alert_id}/explain`.
   - The backend retrieves the simulated alert from MongoDB.
   - The GeminiThreatExplainer evaluates the numerical deviations and structures an objective incident brief.
   - React displays the resulting summary, risk analysis, and recommended investigation steps.
   - Direct frontend calls to Gemini are strictly prohibited.

---

## 8. Demo Reset Safeguards

The `POST /api/v1/simulator/reset` endpoint safely clears simulation data:
- Filters explicitly on `{"$or": [{"is_simulated": True}, {"user_type": "SIMULATED"}, {"user_id": {"$regex": "^SIM_"}}]}`.
- Deletes both simulated alerts and simulated incident briefs.
- Production CERT records and genuine enterprise alerts cannot be matched by this query and remain untouched.

---

## 9. Security & Role-Based Access Control (RBAC)

All simulation endpoints require valid JWT authentication:
- `ADMIN`: Permitted to run simulations, view streams, and reset demo data.
- `ANALYST`: Permitted to run simulations, view streams, and reset demo data.
- `VIEWER`: Denied execution with HTTP 403 Forbidden.

---

## 10. Limitations

1. **Synthetic Nature**: Generated events reflect controlled demonstration patterns rather than the full stochastic noise of real corporate networks.
2. **Model Retraining Excluded**: The simulator is an inference demonstration tool; it does not update tree structures or calibration weights.
3. **No Malicious Accusation**: Simulated users are never labeled as malicious employees; outputs denote anomalous deviation from empirical baselines.
