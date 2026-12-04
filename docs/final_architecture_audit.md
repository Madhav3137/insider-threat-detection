# SentinelAI — Comprehensive System Architecture Audit

**Date of Audit**: September 2026  
**Status**: Complete & Production-Hardened (Phase 15)  
**System**: SentinelAI — AI-Based Insider Threat Detection & Behavioral Analytics System  

---

## Executive Summary

This architecture audit provides a rigorous, ground-truth technical inspection of SentinelAI. SentinelAI is designed as an end-to-end cybersecurity platform that combines unsupervised machine learning (Isolation Forest), automated telemetry behavioral aggregation, a real-time SOC dashboard, analyst case management, and grounded Generative AI reasoning (Google Gemini with Retrieval-Augmented Generation).

---

## A. Architecture Overview

SentinelAI operates on a decoupled multi-tier architecture:
1. **Client Tier**: Single Page Application built with React 19, Vite, TailwindCSS, and Lucide icons.
2. **Real-Time Communication Layer**: WebSocket server managed by FastAPI's Starlette engine broadcasting alert notifications, live simulation steps, and case mutation events.
3. **API & Application Service Layer**: FastAPI 0.115+ application exposing modular RESTful endpoints organized under `/api/v1`.
4. **Machine Learning Pipeline**: Scikit-Learn `IsolationForest` unsupervised behavioral anomaly detector conditioned on a `RobustScaler` transformation over 20 authoritative behavioral features.
5. **Retrieval-Augmented Generation (RAG) Subsystem**: Local TF-IDF and cosine-similarity vector retrieval indexing authoritative SOC playbooks, compliance standards, and investigative protocols.
6. **AI Reasoning Engine**: Google Gemini (via `@google/genai` SDK) utilizing strict prompt delimiters, parameter-bounded temperature, schema validation, and fallback mechanisms.
7. **Persistence Tier**: MongoDB database persisting raw feature streams, alerts, cases, case briefs, audit timelines, and user identities.

```mermaid
flowchart TD
    subgraph Data Tier
        CERT[CERT r4.2 Telemetry] --> Ingestion[Data Ingestion Service]
        Sim[Threat Simulator] --> FeatureEng[User-Day Feature Aggregator]
        Ingestion --> FeatureEng
    end

    subgraph ML Pipeline
        FeatureEng --> Clean20[Exact 20 Features Vector]
        Clean20 --> Scaler[RobustScaler Artifact]
        Scaler --> IF[Isolation Forest Model]
        IF --> Score[Normalized Anomaly Score 0-100]
    end

    subgraph Alert & Case Management
        Score --> AlertSvc[Alert Service]
        AlertSvc --> Mongo[(MongoDB)]
        AlertSvc --> WS[WebSocket Manager]
        AlertSvc --> CaseSvc[Case Management Service]
    end

    subgraph Grounded AI Investigation
        CaseSvc --> EvPkg[Structured Evidence Package]
        EvPkg --> RAG[RAG Retrieval Engine]
        KB[(Security Knowledge Base)] --> RAG
        EvPkg --> PromptBuilder[Prompt Boundary Formatter]
        RAG --> PromptBuilder
        PromptBuilder --> Gemini[Google Gemini 2.5 Flash]
        Gemini --> GroundingGuard[Citation & Grounding Validator]
        GroundingGuard --> BriefRepo[(Case Brief Persistence)]
    end

    subgraph SOC Analyst UI
        WS --> ReactUI[React SOC Frontend]
        CaseSvc --> ReactUI
        BriefRepo --> ReactUI
        Analyst[Human SOC Analyst] -->|Reviews & Resolves| ReactUI
    end
```

---

## B. ML Pipeline

1. **Algorithm**: `sklearn.ensemble.IsolationForest` (unsupervised tree ensemble).
2. **Parameters**:
   - `n_estimators`: 200
   - `contamination`: 0.015 (1.5%)
   - `max_samples`: 256
   - `random_state`: 42
   - `bootstrap`: False
3. **Input Dimensionality**: Exactly 20 behavioral features aggregated per user-day.
4. **Pre-processing & Scale-Invariance**: `IsolationForest` decision trees are scale-invariant under monotonic transformations, so inference operates directly on the 20 raw behavioral features; `sklearn.preprocessing.RobustScaler` is fitted alongside for auxiliary baseline/dispersion diagnostics.
5. **Output**:
   - Raw decision score: Decision function value $[-0.5, +0.5]$.
   - Anomaly Flag: `True` if raw score is below threshold; `False` otherwise.
   - Normalized Anomaly Score: Inverted min-max percentile mapping onto $[0.0, 100.0]$.
   - Severity Tier:
     - Score $\ge 80$: `CRITICAL`
     - Score $65 \le s < 80$: `HIGH`
     - Score $50 \le s < 65$: `MEDIUM`
     - Score $< 50$: `LOW`
6. **Target Leakage Prohibition**: Excluded direct intent signals (`job_search_visits`, `cloud_storage_visits`) to guarantee empirical rigor.

---

## C. Data Pipeline

1. **Ingestion Modalities**:
   - **CERT Ingestion**: Processes multi-gigabyte raw CERT r4.2 streams (`logon.csv`, `device.csv`, `email.csv`, `http.csv`, `file.csv`).
   - **Feature Aggregator**: Aggregates event timestamps and properties per user-day (`YYYY-MM-DD`).
   - **Simulator Streams**: Synthesizes structured event streams conforming exactly to CERT event schemas.
2. **Output Collections**:
   - `user_day_features`: Stores chronological feature vectors.
   - `alerts`: Stores flagged anomalous deviations.
   - `cases`: Aggregates related alerts for multi-day triage.

---

## D. API Layer

FastAPI application structured with strict Pydantic validation, explicit typing, and modular routers:
- `/api/v1/auth`: Authentication, JWT issuance, profile inspection.
- `/api/v1/users`: User management and RBAC role assignments.
- `/api/v1/ml`: Model information, feature schema, and single-vector prediction.
- `/api/v1/alerts`: Querying, filtering, and detail retrieval for alerts.
- `/api/v1/cases`: Full SOC case lifecycle management, alert linking, and analyst resolution.
- `/api/v1/cases/{id}/investigate`: Grounded AI investigation orchestration.
- `/api/v1/rag`: Knowledge document upload, indexing, vector search, and health metrics.
- `/api/v1/simulator`: Threat scenario execution and progressive telemetry simulations.
- `/api/v1/ws`: Real-time WebSocket subscriptions.
- `/health` & `/api/v1/health`: System health and component readiness checks.

---

## E. Database Architecture

MongoDB running on `localhost:27017` (database: `insider_threat`):
1. `users`: Credentials, password hashes, role assignments.
2. `alerts`: Anomaly alerts with source tagging (`CERT`, `SIMULATOR`).
3. `cases`: SOC cases with audit timelines, related alerts, affected users, and resolutions.
4. `case_counters`: Atomic integer sequence counter for monotonic `CASE-XXXX` identifiers.
5. `case_investigation_briefs`: Cached AI investigation briefs, RAG citations, and grounding metadata.
6. `incident_briefs`: Alert-level Gemini reasoning summaries.
7. `user_day_features`: Baseline behavioral features indexed by `(user_id, date)`.
8. `rag_documents`: Security knowledge base document records.
9. `rag_chunks`: Chunked text passages indexed with TF-IDF vector metadata.

---

## F. Authentication Architecture

- **Token Format**: Standard JSON Web Tokens (JWT) signed with HMAC-SHA256 (`HS256`).
- **Secret Management**: Loaded from `JWT_SECRET` environment variable (minimum 32 bytes).
- **Expiration**: Defaults to 60 minutes (`JWT_ACCESS_TOKEN_EXPIRE_MINUTES`).
- **Storage Strategy**: Stored client-side in browser `localStorage` and dispatched via `Authorization: Bearer <token>` headers.
- **Password Protection**: Salted and hashed using `bcrypt` via Passlib. Password plaintext is never logged, stored, or reflected.

---

## G. Role-Based Access Control (RBAC)

Three authoritative roles:
1. `ADMIN`: Full administrative control (user management, role promotion, knowledge document ingestion, simulation reset).
2. `ANALYST`: Operational security control (viewing alerts, creating/updating cases, linking/unlinking alerts, adding case notes, executing AI investigations, resolving cases).
3. `VIEWER`: Read-only auditing (viewing dashboard, alerts, cases, analytics, model info, and existing AI briefs; prohibited from case mutation, RAG upload, or AI brief generation).

Enforcement is strictly implemented in the backend via FastAPI dependency injection (`require_roles([...])`).

---

## H. WebSocket System

- **Endpoint**: `/api/v1/ws`
- **Protocol**: Raw WebSocket with JSON frame payloads.
- **Connection Management**: `ConnectionManager` tracking active client channels with automatic cleanup on disconnect.
- **Broadcast Events**:
  - `ALERT_CREATED`: Dispatched when an alert is flagged.
  - `SIMULATION_STEP`: Dispatched during progressive multi-step simulation.
  - `CASE_CREATED` / `CASE_UPDATED`: Dispatched upon case lifecycle changes.

---

## I. RAG Subsystem

- **Chunking Engine**: Recursive text chunking with 1,000-character windows and 150-character overlap.
- **Vector Space Model**: Local TF-IDF vectorizer fitted over tokenized document chunks.
- **Similarity Metric**: Cosine similarity bounded in $[0.0, 1.0]$.
- **Knowledge Categories**: `insider_threat_playbooks`, `security_policies`, `incident_response`, `mitre_attack_mappings`.
- **Epistemological Constraint**: Retrieved knowledge chunks are strictly presented as investigative reference material and never treated as telemetry proof of guilt.

---

## J. Gemini AI Reasoning Engine

- **Model**: `gemini-2.5-flash` via `@google/genai` Python SDK.
- **System Prompt**: Enforces SOC investigator persona, forbids assumption of malicious intent, requires citing verified evidence, and demands citing retrieved RAG documents.
- **Prompt Injection Defense**: Telemetry and knowledge are wrapped in explicit boundary tags (`<TELEMETRY_EVIDENCE>` and `<RETRIEVED_SECURITY_KNOWLEDGE>`). User-controlled input is treated strictly as data.
- **Deterministic Fallback**: If `GEMINI_API_KEY` is missing, invalid, rate-limited, or network fails, a rule-based engine generates structured briefs with verified feature deviations and populated RAG citations without failing.

---

## K. Case Management Lifecycle

1. **State Machine**:
   - `OPEN`: Case created; awaiting analyst assignment.
   - `INVESTIGATING`: Case actively claimed and triaged.
   - `RESOLVED`: Final analyst determination recorded (`TRUE_POSITIVE`, `FALSE_POSITIVE`, `POLICY_VIOLATION`, `BENIGN_ANOMALY`).
   - `CLOSED`: Case archived. Can be reopened with audit reason.
2. **Audit Timeline**: Every mutation (status change, note addition, alert link/unlink, resolution) logs an immutable timeline entry with actor identity and timestamp.
3. **Sequential Identifiers**: Atomically incremented `CASE-0001`, `CASE-0002`, etc.

---

## L. Frontend Implementation

- **Framework**: React 19 with Vite 8.3.0.
- **Styling**: TailwindCSS with bespoke dark cyber SOC design language.
- **Key Modules**:
  - `Dashboard`: Executive KPI tiles, recent alerts, risk radar.
  - `Alerts`: Filterable table with severity badges, source indicators, and escalation buttons.
  - `Cases`: Filterable incident kanban and case table.
  - `CaseDetailPage`: Comprehensive investigation console featuring Telemetry Evidence Summary, Feature Deviation Table, RAG Knowledge Source Citations, AI Investigation Guidance, Timeline, and Resolution Action Modal.
  - `Simulator`: Interactive scenario runner with live progressive charts.
  - `Analytics`: User Behavioral Analytics (UBA) anomaly heatmaps and feature distributions.

---

## M. Threat Simulator

- **Scenarios**:
  - Scenario 1: Normal Employee Day (low activity, 0 anomalies).
  - Scenario 2: After-Hours Data Access (late night logins, elevated web counts).
  - Scenario 3: Bulk USB / Removable Media Copy (excessive file copies to USB).
  - Scenario 4: Multi-Action Risk (combined after-hours login + mass USB copying + external emails).
- **Isolation Guarantee**: All simulated records are labeled `is_simulated: true`, `source: "SIMULATOR"`, and prefixed `SIM_`.

---

## N. Security Architecture

1. **Secrets Hygiene**: Zero API keys, database credentials, or JWT secrets in code or git history.
2. **File Upload Hardening**: Extension whitelisting (`.md`, `.pdf`, `.txt`), file size cap (10 MB), path traversal sanitization, and secure memory buffering.
3. **Error Redaction**: HTTP exceptions return uniform JSON (`{"error": true, "status_code": N, "detail": "..."}`) with no stack traces or server filepaths.
4. **Input Sanitization**: MongoDB regex searches escape special characters to prevent NoSQL injection.

---

## O. Known Technical Limitations

1. **Unsupervised Ranking**: Isolation Forest identifies outliers in behavioral feature space; it cannot determine legal intent or malicious mindset.
2. **Class Imbalance**: High-severity insider incidents represent $<0.2\%$ of user-days; ranking thresholding requires analyst verification.
3. **Local Vector Store**: TF-IDF retrieval is lexical-statistical rather than deep semantic transformer embeddings.
4. **Deployment Scope**: Local academic SOC prototype running on a single host; enterprise horizontal scale would require distributed Kafka/Redis broker architectures.
