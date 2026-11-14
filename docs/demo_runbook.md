# SentinelAI — End-to-End SOC Demonstration Runbook

**Audience**: Evaluation Committee, Viva Examiners, Project Reviewers  
**Purpose**: Deterministic step-by-step procedure to execute, observe, and verify SentinelAI during a live demonstration.

---

## 1. Demonstration Prerequisites

Before beginning the demonstration, ensure services are operational:

```bash
# Terminal 1: Start Backend (Port 8000)
./scripts/start_backend.sh

# Terminal 2: Start Frontend (Port 5173)
./scripts/start_frontend.sh
```

- Backend OpenAPI documentation: `http://localhost:8000/docs`
- SOC Dashboard application: `http://localhost:5173`

---

## 2. Step-by-Step Primary Demo Script (19 Checkpoints)

### Step 1: User Logs into SentinelAI
- Open browser to `http://localhost:5173/login`.
- Enter Analyst credentials:
  - **Email**: `analyst@sentinel.ai`
  - **Password**: `Password123!`
  *(Or register a new Analyst account via `/register`)*
- Click **"Sign In"**.

### Step 2: Dashboard Opens
- Observe the **SOC Overview**:
  - Live metric KPI cards: Total Alerts, Active Anomalies, Open Cases, Monitored Users.
  - Anomaly Severity Distribution radar/bar chart.
  - Recent Alerts Feed.
  - System Health status indicator (MongoDB: Connected, ML Model: Ready, Gemini: Ready/Fallback).

### Step 3: SOC Receives an Anomalous Event
- Navigate to `/simulator` in the left sidebar.
- Select the scenario: **"Multi-Action High Risk Exfiltration"**.
- Click **"Run Simulation"**.
- Observe the 5 progressive steps execute in real time.
- At Step 4 and 5, watch the behavioral deviation accumulate (after-hours logins + USB connections + external emails).
- The Isolation Forest scores the vector and flags an anomaly ($\text{Score} \ge 80$, `CRITICAL`).

### Step 4: Alert is Visible
- The real-time notification toaster announces the newly generated alert.
- Click **"Alerts"** in the sidebar (or click the toaster link).
- The top row shows the new alert:
  - Severity: `CRITICAL` (Red)
  - Anomaly Score: `94.2`
  - Source: `SIMULATOR` (Yellow badge)
  - User: `SIM_EMP_9012`

### Step 5: Analyst Opens Alert
- Click the alert row or the **"View Details"** icon.
- Inspect the alert breakdown:
  - Primary indicators: `usb_connect_count`, `files_copied`, `after_hours_login_count`.
  - Machine learning confidence score.
  - Telemetry summary.

### Step 6: Analyst Escalates Alert to a Case
- In the Alert Detail view, click the blue **"Escalate to Case"** button.
- In the escalation modal:
  - Title: `Potential Data Exfiltration via Removable Media`
  - Priority: `HIGH`
  - Assigned To: `Self`
- Click **"Confirm Escalation"**.
- A notification confirms: `Case CASE-0005 created successfully`.

### Step 7: Case Opens
- The UI transitions directly to the Case Detail page: `/cases/CASE-0005`.
- Observe case header: Sequential ID `CASE-0005`, Status badge `OPEN`, Severity `HIGH`, Data Source `SIMULATOR`.

### Step 8: Telemetry Evidence is Displayed
- In the **"Telemetry Evidence Summary"** section:
  - Displays actual empirical user-day observation.
  - Shows 4 USB connections, 18 copied files, 2 after-hours logins.
  - Clear epistemological boundary: Labeled *Verified System Logs*.

### Step 9: Feature Deviations are Displayed
- In the **"Feature Deviations & Anomaly Indicators"** table:
  - Table shows:
    - Feature: `usb_connect_count` | Observed: `4.0` | Baseline: `0.0` | Deviation: `+4.0` (High deviation)
    - Feature: `files_copied` | Observed: `18.0` | Baseline: `0.2` | Deviation: `+17.8` (High deviation)
    - Feature: `after_hours_login_count` | Observed: `2.0` | Baseline: `0.0` | Deviation: `+2.0` (High deviation)

### Step 10: Analyst Generates AI Investigation
- In the **"AI Investigation Assistant"** panel:
- Note the status: `Awaiting Investigation Generation`.
- Click the cyan button: **"Generate AI Investigation Brief"**.

### Step 11: RAG Retrieves Relevant Security Knowledge
- RAG engine vectorizes the deviation theme (`removable_media`, `data_exfiltration`).
- It retrieves 2 authoritative chunks from `knowledge/insider_threat_playbooks.md` and `knowledge/security_policies.md`.
- Retrieval similarity scores ($0.78$ - $0.85$) are computed and attached.

### Step 12: Gemini Generates Grounded Investigation
- The structured evidence package + retrieved RAG chunks are submitted to Gemini.
- The model produces a grounded, structured investigation brief conforming strictly to the SentinelAI schema.

### Step 13: Knowledge Citations are Displayed
- Under **"Retrieved Security Knowledge Sources"**:
  - Shows cards for cited documents:
    - `Removable Media & Endpoint Security Policy (SEC-POL-04)`
    - `SOC Playbook: Bulk Data Exfiltration Triage (SOP-EXFIL-02)`
  - Displays document ID, category, section, and similarity score.
  - Displays relevance explanation citing specific policy sections.

### Step 14: Recommended Investigation Steps Appear
- Under **"Recommended Investigation Steps"**:
  - Step 1: Query workstation endpoint event log for USB serial number and vendor ID.
  - Step 2: Cross-reference copied file names against sensitive document classification database.
  - Step 3: Check proxy logs for concurrent file transfers to cloud storage or personal webmail.
  - Step 4: Contact user's department manager to verify if USB usage was pre-authorized.

### Step 15: Evidence Gaps Appear
- Under **"Evidence Gaps & Missing Telemetry"**:
  - Gap 1: Content inspection of copied files is unavailable in network telemetry.
  - Gap 2: Physical badge access logs not correlated with workstation login timestamp.

### Step 16: Analyst Adds a Note
- In the **"Analyst Notes & Activity Log"** panel:
- Type in the note box:
  ```
  Verified USB device serial. Device belongs to an unencrypted personal Kingston drive. Contacting line manager for authorization check.
  ```
- Click **"Add Note"**.
- Note appears immediately in the timeline with the analyst's name and UTC timestamp.

### Step 17: Analyst Changes Case Status
- Click the **"Status"** dropdown in the Case Actions header.
- Select **"Mark as Investigating"**.
- Status updates to `INVESTIGATING` (Blue badge).
- Case timeline logs the status transition.

### Step 18: Analyst Resolves the Case
- Click the emerald **"Resolve Case"** button.
- In the Resolution Modal:
  - **Resolution Type**: `POLICY_VIOLATION`
  - **Resolution Summary**: `Unauthorized transfer of sensitive files to unapproved personal USB drive confirmed. No evidence of external exfiltration beyond the removable device.`
  - **Remediation Reference**: `Security incident reported to HR and device confiscated for forensic imaging.`
- Click **"Confirm Resolution"**.

### Step 19: Final Analyst Resolution is Visible
- Case status transitions to `RESOLVED` (Green badge).
- The **"Authoritative Analyst Resolution"** card displays:
  - Resolution Type: `POLICY_VIOLATION`
  - Finding Statement: Analyst summary.
  - Resolver: Analyst email and timestamp.
- Case timeline records the final resolution audit event.

---

## 3. Real CERT Data Demonstration Workflow

To prove that SentinelAI works identically on real CERT r4.2 telemetry:

1. In the sidebar, navigate to **"Alerts"**.
2. Click the **"Data Source"** filter dropdown and select **"CERT (Real Data)"**.
3. Select an alert from real CERT user-day `ACM2278` on date `2010-06-15`.
   - Source badge: `CERT (Real Data)` (Green badge)
   - Feature: `after_hours_login_count: 1`, `web_request_count: 142`
4. Click **"Escalate to Case"**.
5. Generate AI investigation.
6. Observe how the system distinguishes:
   - Real empirical telemetry (CERT) from simulated telemetry.
   - Grounded AI guidance emphasizes hypothesis testing rather than proof of malice.
7. Resolve as `BENIGN_ANOMALY` with reason: `Authorized maintenance window`.

---

## 4. Resetting Simulation Data Cleanly

To restore SentinelAI to a pristine demonstration state without deleting real CERT records:

1. Click **"Simulator"** in the sidebar.
2. Click the red button **"Reset Simulation Data"**.
3. Confirm in the dialog.
4. Response confirms: `Removed N simulated alerts, N incident briefs, and N simulated cases`.
5. Check `/cases` and `/alerts`: Real CERT data remains 100% intact!
