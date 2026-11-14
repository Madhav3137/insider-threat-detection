# SentinelAI — Phase 14D: SOC Case Investigation UI

## 1. Executive Summary & Purpose
Phase 14D delivers the frontend Security Operations Center (SOC) investigation experience for SentinelAI incident cases. It integrates **Phase 14A AI Investigations** and **Phase 14B/C RAG Knowledge Citations** into an ergonomic, high-density dashboard that makes the epistemological boundaries between empirical telemetry facts, model statistics, AI interpretation, and operational playbook knowledge immediately obvious.

```
                    ┌──────────────────────────────┐
                    │       Case Detail Page       │
                    └──────────────┬───────────────┘
                                   │
         ┌─────────────────────────┴─────────────────────────┐
         │                                                   │
         ▼                                                   ▼
┌─────────────────────────────────┐         ┌─────────────────────────────────┐
│       Left Column (2 Cols)      │         │      Right Column (1 Col)       │
├─────────────────────────────────┤         ├─────────────────────────────────┤
│ 1. Case Scope & Background      │         │ 1. Case Status Actions          │
│ 2. Telemetry Evidence Summary   │         │    - Change Status (OPEN->INV)  │
│    - Peak Anomaly Gauge         │         │    - Assign Analyst             │
│    - Feature Deviations Table   │         │    - Resolve / Close / Reopen   │
│ 3. AI Investigation Panel       │         │ 2. Case Audit Timeline          │
│    - Executive Summary          │         │    - Chronological log of       │
│    - Behavioral Narrative       │         │      all system & analyst events│
│    - Investigation Confidence   │         └─────────────────────────────────┘
│    - Security Knowledge Cards   │
│    - Recommended Actions        │
│    - Evidence Gaps Notice       │
│    - Collapsible RAG Telemetry  │
│    - Mandatory AI Disclaimer    │
│ 4. Associated Alerts            │
│ 5. Analyst Notes (Append-Only)  │
│ 6. Authoritative Resolution     │
└─────────────────────────────────┘
```

---

## 2. Visual Hierarchy & Category Separation

To prevent cognitive errors during high-stress triage, SentinelAI strictly isolates five distinct data categories:

| Category | UI Component | Visual Styling & Badges | Epistemological Meaning |
| :--- | :--- | :--- | :--- |
| **Telemetry Evidence** | `EvidenceSummary.jsx`, `FeatureDeviationTable.jsx` | Dark navy container (`#0d1322`), cyan icons, blue info banner | **WHAT HAPPENED:** Empirical telemetry from endpoint/network sensors. Does not prove malice. |
| **ML Analysis** | `AnomalyScoreGauge.jsx`, `FeatureDeviationTable.jsx` | Isolation Forest gauge, z-score pills (`+4.20σ`), directional arrows | **WHY IT WAS FLAGGED:** Mathematical deviation from empirical baseline. |
| **AI Interpretation** | `CaseInvestigationPanel.jsx` | Cyan gradient glow, sparkle icons, `"Investigation Confidence"` bar | **WHAT THE AI THINKS:** Advisory narrative synthesizing observed deviations. |
| **RAG Security Knowledge** | `KnowledgeSourceCard.jsx` | Sub-panel, category tags (`removable_media`, `soc_playbooks`), `"Procedural guidance, not evidence"` | **HOW TO INVESTIGATE:** Standard operating procedures and policies. |
| **Analyst Decision** | `CaseStatusActions.jsx`, `CaseResolutionModal.jsx`, `CaseNotes.jsx` | Emerald badge, human author labels, append-only timestamps | **FINAL ADJUDICATION:** Authoritative human verdict. |

---

## 3. Component Architecture

### `CaseInvestigationPanel.jsx`
The primary coordinator for AI investigation workflows:
- **States:**
  - `NOT_GENERATED`: Shows informational prompt with **[Generate AI Investigation]** button.
  - `GENERATING`: Displays animated spinner and status (*"Synthesizing Grounded Investigation Brief..."*).
  - `GENERATED`: Renders complete grounded brief with citations and metadata.
  - `FALLBACK`: Displays amber fallback badge (*"Deterministic Fallback"*) when Gemini is unconfigured or offline.
  - `FAILED`: Renders recoverable error banner with retry options.
- **Investigation Confidence:** Labeled explicitly as `"Investigation Confidence"` with hover tooltip:
  > *"Confidence reflects the completeness and consistency of available evidence, not likelihood of malicious intent."*

### `KnowledgeSourceCard.jsx`
Displays retrieved security playbooks:
- Document Title, Category badge (`removable_media`, `email_security`, `soc_playbooks`, etc.).
- Section heading, chunk index, vector similarity score percentage (e.g., `Match: 88%`).
- Expandable drawer allowing analysts to view standard operating procedure text without leaving the dossier.
- Mandatory sub-label: `"Retrieved security knowledge — procedural guidance, not evidence."`

### `InvestigationSteps.jsx`
Displays actionable triage steps:
- Interactive checklist where analysts can mark steps as completed in local session state.
- Mandatory advisory badge: `"AI-generated guidance — advisory only, no automated remediation"`.
- Emphasizes that SentinelAI **never** executes automated remediation, disables accounts, or modifies endpoints.

### `EvidenceGaps.jsx`
Highlights incomplete telemetry coverage:
- Renders warning callout listing missing context (e.g., missing process command trees, missing badge reader swipes, lack of email body payload inspection).
- Mandatory footnote: `"Notice: Additional evidence may be required before reaching a final conclusion."`

### `InvestigationMetadata.jsx`
Collapsible technical drawer for compliance and auditability:
- Displays AI Engine (`gemini-2.5-flash`), Execution Mode (`AI GENERATED` vs `DETERMINISTIC FALLBACK`), Vector Index Status, Chunk Count, Retrieval Latency, Sanitized Search Query, and SHA-256 Evidence Hash.

---

## 4. Role-Based Access Control (RBAC)

SentinelAI enforces strict RBAC at both the API and UI layers:

- **`ADMIN` & `ANALYST`:**
  - Can click **[Generate AI Investigation]** and **[Regenerate Investigation]**.
  - Can change case status, assign analysts, add audit notes, and resolve cases.
- **`VIEWER`:**
  - Can review existing generated investigations (`GET /api/v1/cases/:id/investigate`).
  - Generation and status mutation buttons are replaced with a read-only pill: `"Read-Only Access (VIEWER)"`.

---

## 5. Real-Time WebSocket Synchronization

`CaseDetailPage.jsx` integrates with `websocketService`:
- Subscribes to case updates and investigation events (`CASE_INVESTIGATED`, `CASE_UPDATED`, `CASE_STATUS_CHANGED`).
- When an event matches the active `caseId`, the dossier state and investigation brief refresh automatically without requiring page reloads.
- Shows non-intrusive live toast notifications in the upper dossier bar.
