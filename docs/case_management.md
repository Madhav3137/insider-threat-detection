# SentinelAI — SOC Case & Incident Management Architecture

## Phase 13A Backend Foundation Specification

This document specifies the technical architecture, data model, lifecycle state transitions, RBAC policies, and REST APIs for SentinelAI's **SOC Case & Incident Management Foundation**.

---

## 1. Architectural Overview & Workflow

SentinelAI elevates the detection lifecycle from isolated alert monitoring to enterprise SOC incident lifecycle management:

```
Telemetry (CERT / Simulator)
         ↓
Feature Engineering (20 Clean Production Features)
         ↓
Isolation Forest Inference & RobustScaler
         ↓
Anomaly Score & Severity Classification
         ↓
Alert Generation (AlertService)
         ↓
Incident Escalation (POST /alerts/{alert_id}/case or POST /cases)
         ↓
Case Lifecycle Management (OPEN → INVESTIGATING → RESOLVED → CLOSED)
         ↓
Analyst Root-Cause Resolution & Append-Only Audit Timeline
         ↓
Real-Time SOC Broadcast (WebSocket Notification Engine)
```

### Key Principles

1. **Isolation Forest Model Unchanged**: The underlying ML model, RobustScaler, and 20 authoritative features remain intact and strictly separate from operational incident management.
2. **Deterministic, Collision-Proof Case IDs**: Formatted as `CASE-YYYYMMDD-XXXX` via atomic database counters.
3. **Strict Telemetry Source Segregation**: Source is tracked as `CERT` (pure real data), `SIMULATOR` (pure synthetic), or `MIXED` (multi-source correlation).
4. **Duplicate Prevention**: An active alert can only belong to one active case at a time, rejecting duplicate escalations with `409 Conflict`.
5. **Immutable Audit Trails**: Analyst notes are append-only; timeline events capture every action, operator, and timestamp.

---

## 2. Case Lifecycle State Machine

Cases follow a deterministic, auditable state machine:

```mermaid
stateDiagram-v2
    [*] --> OPEN: Case Created (Alert Escalation / Manual)
    OPEN --> INVESTIGATING: Triage Begun (Status Update / Assignment)
    INVESTIGATING --> RESOLVED: Analyst Resolution Submitted
    RESOLVED --> CLOSED: Case Closed (Verified & Signed Off)
    RESOLVED --> INVESTIGATING: Case Reopened (New Evidence / Activity)
    CLOSED --> INVESTIGATING: Case Reopened (/reopen endpoint)
    
    note right of OPEN
        Invalid transitions:
        OPEN -> CLOSED (400 Bad Request)
        OPEN -> RESOLVED (400 Bad Request)
    end note
    
    note right of INVESTIGATING
        Invalid transitions:
        INVESTIGATING -> OPEN (400 Bad Request)
        INVESTIGATING -> CLOSED (400 Bad Request)
    end note
```

### Transition Validation Rules

| Current Status | Permitted Target Status | API Method | Requirement |
| :--- | :--- | :--- | :--- |
| `OPEN` | `INVESTIGATING` | `PATCH /cases/{id}/status` | Optional triage explanation reason |
| `INVESTIGATING` | `RESOLVED` | `POST /cases/{id}/resolve` | Mandatory `resolution_type` & `summary` |
| `RESOLVED` | `CLOSED` | `POST /cases/{id}/close` | Final closure confirmation |
| `RESOLVED` | `INVESTIGATING` | `POST /cases/{id}/reopen` | Mandatory audit reason |
| `CLOSED` | `INVESTIGATING` | `POST /cases/{id}/reopen` | Mandatory audit reason |

Any transition outside these validated paths is strictly rejected with `HTTP 400 Bad Request`.

---

## 3. Case Data Model & Schema

### MongoDB Case Document (`cases` Collection)

```json
{
  "_id": "ObjectId(...)",
  "case_id": "CASE-20260920-0001",
  "title": "Suspicious Off-Hours Data Access — CERT_EC7908",
  "description": "User exhibited anomalous file exfiltration activity after midnight.",
  "severity": "CRITICAL",
  "priority": "P1",
  "status": "OPEN",
  "assigned_to": {
    "user_id": "USR_1A59625E",
    "email": "analyst@sentinel.ai",
    "name": "Primary SOC Analyst",
    "role": "ANALYST"
  },
  "created_by": {
    "user_id": "USR_1A59625E",
    "email": "analyst@sentinel.ai",
    "name": "Primary SOC Analyst",
    "role": "ANALYST"
  },
  "related_alert_ids": ["ALT-CERT-6AB00887"],
  "affected_user_ids": ["CERT_EC7908"],
  "source": "CERT",
  "is_simulated": false,
  "tags": ["exfiltration", "after-hours", "high-priority"],
  "notes": [
    {
      "note_id": "b18b4512-3fa8-4e89-980b-9d48bbf3ceb2",
      "text": "Confirmed unauthorized USB insertion matching serial USBDV-9901.",
      "author": { ... },
      "created_at": "2026-09-20T16:15:00.000Z"
    }
  ],
  "timeline": [
    {
      "event_id": "d0e12345-6789-4abc-def0-123456789abc",
      "event_type": "CASE_CREATED",
      "action": "CASE_CREATED",
      "timestamp": "2026-09-20T16:10:00.000Z",
      "performed_by": { ... },
      "metadata": {
        "source": "CERT",
        "severity": "CRITICAL",
        "priority": "P1",
        "alert_count": 1
      }
    }
  ],
  "resolution": {
    "resolution_type": "CONFIRMED_INCIDENT",
    "summary": "Malicious insider attempting IP exfiltration prior to resignation.",
    "resolved_by": { ... },
    "resolved_at": "2026-09-20T17:45:00.000Z",
    "notes": "Device quarantined; escalated to HR and corporate legal counsel."
  },
  "created_at": "2026-09-20T16:10:00.000Z",
  "updated_at": "2026-09-20T17:45:00.000Z",
  "resolved_at": "2026-09-20T17:45:00.000Z",
  "closed_at": null
}
```

### Deterministic Atomic Counter (`case_counters` Collection)

To guarantee monotonically increasing, collision-proof case IDs without race conditions during concurrent SOC triage operations:

```python
date_str = datetime.now(timezone.utc).strftime("%Y%m%d")
counter_doc = await db["case_counters"].find_one_and_update(
    {"_id": f"case_{date_str}"},
    {"$inc": {"seq": 1}},
    upsert=True,
    return_document=ReturnDocument.AFTER,
)
case_id = f"CASE-{date_str}-{counter_doc['seq']:04d}"
```

---

## 4. Telemetry Source Segregation

SentinelAI enforces strict source integrity when alerts are linked to cases:

| Condition | Case `source` | Case `is_simulated` |
| :--- | :--- | :--- |
| All linked alerts have `is_simulated == False` | `CERT` | `False` |
| All linked alerts have `is_simulated == True` | `SIMULATOR` | `True` |
| Linked alerts contain both CERT and Simulator alerts | `MIXED` | `False` |
| Manual case created without initial alerts | Default `CERT` or `SIMULATOR` based on affected users | `False` |

---

## 5. Standard Analyst Resolution Taxonomy

To avoid false assumptions and maintain objective scientific rigor, ML model anomaly scores do **not** claim malicious intent. Only human SOC analysts determine resolution categories:

1. **`CONFIRMED_INCIDENT`**: Verified malicious insider activity, data exfiltration, sabotage, or policy sabotage.
2. **`FALSE_POSITIVE`**: Authorized system operation (e.g. scheduled nocturnal backup, IT maintenance, vulnerability scanning).
3. **`BENIGN`**: Normal atypical employee behavior with legitimate business justification.
4. **`ACCOUNT_COMPROMISE`**: Activity originated from a hijacked workstation, external credential theft, or malware.
5. **`POLICY_VIOLATION`**: Non-malicious violation of corporate IT acceptable-use policies (e.g. unapproved personal USB drive).
6. **`UNDETERMINED`**: Telemetry insufficient to establish definitive root cause; case closed or placed under continued surveillance.

---

## 6. Role-Based Access Control (RBAC) Enforcement

| Operation | Route | `ADMIN` | `ANALYST` | `VIEWER` | Unauthenticated |
| :--- | :--- | :---: | :---: | :---: | :---: |
| List Cases | `GET /api/v1/cases` | Allowed | Allowed | Allowed | 401 Unauthorized |
| View Case Detail | `GET /api/v1/cases/{id}` | Allowed | Allowed | Allowed | 401 Unauthorized |
| Case Statistics | `GET /api/v1/cases/stats` | Allowed | Allowed | Allowed | 401 Unauthorized |
| Create Case Manually | `POST /api/v1/cases` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |
| Escalate Alert to Case | `POST /api/v1/alerts/{id}/case` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |
| Update Status | `PATCH /api/v1/cases/{id}/status` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |
| Assign Analyst | `PATCH /api/v1/cases/{id}/assign` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |
| Append Note | `POST /api/v1/cases/{id}/notes` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |
| Link Alert | `POST /api/v1/cases/{id}/alerts/{aid}` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |
| Unlink Alert | `DELETE /api/v1/cases/{id}/alerts/{aid}` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |
| Resolve Case | `POST /api/v1/cases/{id}/resolve` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |
| Close Case | `POST /api/v1/cases/{id}/close` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |
| Reopen Case | `POST /api/v1/cases/{id}/reopen` | Allowed | Allowed | 403 Forbidden | 401 Unauthorized |

---

## 7. Real-Time WebSocket Event Broadcasts

Whenever case state changes occur, `RealtimeService` automatically broadcasts structured events to all connected SOC analysts:

- **`CASE_CREATED`**: Sent when an incident is escalated or created.
- **`CASE_STATUS_CHANGED`**: Sent upon state transition (`OPEN` $\rightarrow$ `INVESTIGATING`, etc.).
- **`CASE_ASSIGNED`**: Sent when ownership is assigned to an analyst.
- **`CASE_NOTE_ADDED`**: Sent when an analyst appends an immutable case note.
- **`CASE_ALERT_LINKED`**: Sent when a new telemetry alert is associated with the case.
- **`CASE_ALERT_UNLINKED`**: Sent when an alert is dissociated.
- **`CASE_RESOLVED`**: Sent upon analyst resolution classification.
- **`CASE_CLOSED`**: Sent when case investigation is formally closed.
- **`CASE_REOPENED`**: Sent when a case is returned to active investigation.

---

## 8. Verification & Test Coverage

Phase 13A is validated by 26 automated unit and integration tests (`tests/test_phase13_case_management.py`):

1. `test_manual_case_creation`
2. `test_case_id_generation_deterministic_sequential`
3. `test_case_creation_from_alert`
4. `test_duplicate_case_prevention_for_active_alert`
5. `test_case_listing`
6. `test_case_pagination`
7. `test_case_filtering`
8. `test_case_detail_with_populated_alerts`
9. `test_valid_status_transitions`
10. `test_invalid_status_transitions_rejected`
11. `test_case_assignment`
12. `test_unauthorized_assignment_or_mutation_by_viewer`
13. `test_append_only_notes`
14. `test_audit_timeline_generation`
15. `test_alert_linking`
16. `test_duplicate_alert_link_prevention`
17. `test_alert_unlinking`
18. `test_case_resolution`
19. `test_case_closure`
20. `test_case_reopening`
21. `test_case_stats_endpoint`
22. `test_rbac_enforcement`
23. `test_real_cert_case_source_preservation`
24. `test_simulator_case_source_preservation`
25. `test_mixed_case_source_handling`
26. `test_websocket_event_broadcasts`

**Total Passing Backend Tests**: 131/131.  
**Frontend Production Build**: Clean (0 compilation errors).
