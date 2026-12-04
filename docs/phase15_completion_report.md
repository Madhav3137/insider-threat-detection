# SentinelAI — Phase 15 Final Hardening, Evaluation & Demo Readiness Report

**Project Title**: SentinelAI — AI-Based Insider Threat Detection & Behavioral Analytics System  
**Phase**: Phase 15 — Final Hardening, Evaluation & Demo Readiness  
**Status**: COMPLETE & PRODUCTION-FROZEN  
**Date**: September 2026  

---

## Executive Summary

Phase 15 represents the final hardening, empirical evaluation, cryptographic verification, and documentation phase of the SentinelAI project. In strict accordance with the Phase 15 boundaries:
- The Isolation Forest model and RobustScaler were **not retrained or modified**.
- The authoritative 20 production features were **preserved exactly**.
- Zero target leakage was introduced (`job_search_visits` and `cloud_storage_visits` remain strictly excluded).
- Zero autonomous endpoint remediation or account disabling actions were created.
- 28 new automated hardening and security tests were implemented, elevating the regression suite to **245 passing tests (100% pass rate, 0 failures)**.
- The React frontend production build compiles cleanly in **335 ms** with **zero hardcoded secrets**.
- Complete, transparent documentation spanning 17 comprehensive documents was compiled.

---

## A. System Audit Results

A full-stack audit across all 15 operational subsystems was executed:
1. **Machine Learning Pipeline**: The 200-tree Isolation Forest and RobustScaler artifacts loaded cleanly and produced consistent, deterministic anomaly scores on empirical CERT user-day vectors.
2. **Data Ingestion**: Multi-channel event parsing (`logon`, `device`, `file`, `email`, `http`) aggregates into 24-hour daily profiles per user.
3. **API Layer**: 32 FastAPI endpoints across 11 modular route files validated with Pydantic typing and custom error formatting.
4. **Database Subsystem**: MongoDB collections (`users`, `alerts`, `cases`, `case_counters`, `case_investigation_briefs`, `user_day_features`, `rag_documents`, `rag_chunks`) indexed with unique and compound keys.
5. **Real-Time WebSocket Layer**: Broadcasts `ALERT_CREATED`, `SIMULATION_STEP`, and `CASE_UPDATED` events to active browser channels in $< 10$ ms.

---

## B. Security Audit Results

1. **Secret Hygiene**: Scanned repository, commit history, and production frontend JS bundle (`dist/assets/*.js`). Zero API keys, MongoDB passwords, or JWT secrets were found.
2. **File Upload Security**: Enforced extension whitelisting (`.md`, `.pdf`, `.txt`), a 10 MB payload cap, filename traversal sanitization (`os.path.basename`), and memory buffering.
3. **Error Redaction**: Unhandled exceptions return sanitized JSON without internal stack traces, system paths, or environment variable values.
4. **NoSQL Injection Defense**: User search queries are escaped using `re.escape()` before MongoDB regex compilation.
5. **Prompt Injection Boundary**: Telemetry facts and security guidelines are wrapped in strict tags (`<TELEMETRY_EVIDENCE>` and `<RETRIEVED_SECURITY_KNOWLEDGE>`). System prompt commands Gemini to treat tagged content strictly as passive data.

---

## C. Machine Learning Evaluation Results

Measured empirically on the CERT r4.2 holdout test partition (45,460 user-days across 1,000 employees):

- **Partitioning**: Chronological split (Train: 239,854 user-days; Val: 45,138 user-days; Test: 45,460 user-days).
- **ROC-AUC**: **0.8215** (Strong global discriminative ability across decision cutoffs).
- **PR-AUC**: **0.00467** (3.2x lift over random guessing on 0.145% baseline prevalence).
- **False Positive Rate**: **1.44%** at default 1.5% contamination.
- **Inference Latency**: **16.42 ms** per single user-day vector.
- **Academic Context**: Isolation Forest operates as an unsupervised anomaly ranking tool to prioritize analyst queues; it is not a definitive binary judge of malicious intent.

---

## D. Model Artifact Cryptographic Integrity

Baseline SHA-256 hashes recorded and verified:

| Artifact Path | SHA-256 Baseline Hash | Status |
| :--- | :--- | :--- |
| `models/isolation_forest_primary.joblib` | `8fa9383c173f6ba563a07abec769a0bda484ca35b2e9374cf14d3781aa85fbfd` | **VERIFIED** |
| `models/scaler.joblib` | `08f1e1264165b7d519f3f2606e65977f0dd641989f7372c28acff12078ddf140` | **VERIFIED** |
| `models/model_metadata.json` | `d694b3d3fb6ea0bb47e883ba26374cd59b310dca9ad099128d942a0fa87517d1` | **VERIFIED** |

---

## E. Dataset Verification

- **Name**: CERT Insider Threat Test Dataset Release 4.2.
- **Volume**: ~135 Million raw activity logs transformed into 330,452 user-day observations.
- **Leakage Prohibition**: `job_search_visits` and `cloud_storage_visits` remain permanently excluded.
- **Source Separation**: Real CERT records are tagged `source: "CERT"` and `is_simulated: false`.

---

## F. RAG Subsystem Verification

- **Document Count**: 19 security policy and playbook documents.
- **Indexed Chunks**: 37 searchable passages.
- **Vector Algorithm**: Local TF-IDF matrix projection with cosine similarity scoring.
- **Retrieval Latency**: **9.22 ms** for top-3 nearest neighbor query resolution.
- **Epistemological Separation**: Retrieved knowledge is supplied strictly as general reference standards and never treated as empirical telemetry evidence.

---

## G. Gemini Reasoning Engine Verification

- **Model**: `gemini-2.5-flash` via `@google/genai` SDK.
- **Grounding Shield**: Automated validator verifies citations against retrieved chunk IDs and strips hallucinated citations.
- **Fallback Engine**: When API keys are absent or network is offline, a deterministic rule-based engine synthesizes structured briefs with verified deviations and RAG citations in **4.85 ms** without crashing.

---

## H. End-to-End Demo Workflows

1. **Workflow A (Real CERT Telemetry)**:
   - Selects real CERT user `ACM2278` (`2010-06-15`).
   - Evaluates real feature vector (`after_hours_login_count: 1`, `web_request_count: 142`).
   - Escalates to Case, executes RAG retrieval, generates grounded brief, and resolves with analyst statement `BENIGN_ANOMALY`.
2. **Workflow B (Threat Simulator)**:
   - Executes multi-action progressive scenario (Steps 1 to 5).
   - Generates real-time WebSocket alert (Score: 94.2, Severity: `CRITICAL`).
   - Escalates to Case, displays feature deviations (+4.0 USB connections, +17.8 copied files), generates grounded AI brief with citations, adds analyst audit note, and resolves as `POLICY_VIOLATION`.

---

## I. Simulator Results & Non-Destructive Reset

- **Scenario Suite**: 4 operational scenarios (Normal Employee, After-Hours Activity, Bulk USB Copy, Multi-Action Risk).
- **Safe Reset**: `POST /api/v1/simulator/reset` purges simulated alerts, cases, and briefs while guaranteeing that historical CERT data is 100% preserved.

---

## J. API Verification

All 32 REST endpoints and WebSocket channels were tested for correct HTTP response codes (200, 201, 400, 401, 403, 404, 409, 422, 500). Sensitive errors return sanitized JSON with zero server filepaths or stack traces.

---

## K. RBAC Matrix Verification

- `PUBLIC`: `/health`, `/api/v1/health`, `/api/v1/auth/login`, `/api/v1/auth/register`.
- `AUTHENTICATED`: `/api/v1/cases` (read), `/api/v1/alerts` (read), `/api/v1/model/info`, `/api/v1/auth/me`.
- `ANALYST`: Case creation, status transition, note addition, alert link/unlink, AI investigation generation, case resolution.
- `ADMIN`: User management, role mutation, RAG document upload/delete, simulation data reset.
- `VIEWER`: Read-only access; receives HTTP 403 Forbidden on all mutation endpoints.

---

## L. Measured Performance Benchmarks

| Subsystem / Metric | Measured Value |
| :--- | :--- |
| Health Check (`/health`) | 24.00 ms |
| ML Model Inference | 16.42 ms |
| RAG Vector Similarity Search | 9.22 ms |
| Cases Listing API | 5.73 ms |
| Alerts Listing API | 3.03 ms |
| AI Investigation (Local Fallback) | 4.85 ms |
| Frontend Production Compile Time | 335 ms |

---

## M. Test Suite Count

- **Previous Test Count (Phase 14D)**: 217 passing tests.
- **Phase 15 Hardening Tests**: 28 new automated tests in `tests/test_phase15_hardening.py`.
- **Final Test Count**: **245 passed**, 0 failed, 2 benign third-party library deprecation warnings.
- **Execution Time**: 25.28 seconds.

---

## N. Frontend Build Status

- **Build Tool**: Vite 8.3.0 (`npm --prefix frontend run build`).
- **Result**: `✓ built in 335ms`.
- **Artifacts**: Clean HTML, CSS (98 kB), JS (1,026 kB).
- **Secret Scan**: Verified zero tokens, API keys, or database URIs in production bundles.

---

## O. Files Created in Phase 15

1. `tests/test_phase15_hardening.py` — 28 automated security, integrity, and regression tests.
2. `scripts/start_backend.sh` — Automated startup script for FastAPI backend.
3. `scripts/start_frontend.sh` — Automated startup script for React frontend.
4. `docs/final_architecture_audit.md` — 15-section technical architecture audit.
5. `docs/demo_runbook.md` — 19-step deterministic live demonstration runbook.
6. `docs/ml_evaluation.md` — Quantitative evaluation report with empirical metrics.
7. `docs/model_card.md` — Model card detailing intended use, inputs, outputs, and limitations.
8. `docs/model_artifact_integrity.md` — SHA-256 cryptographic baseline hashes.
9. `docs/dataset.md` — CERT r4.2 specification and user-day processing methodology.
10. `docs/security_audit.md` — Vulnerability findings, fixes, and verification.
11. `docs/api_reference.md` — Complete REST API manual across 11 modules.
12. `docs/setup.md` — Step-by-step setup guide for fresh environments.
13. `docs/performance.md` — Empirical latency benchmarks across subsystems.
14. `docs/limitations.md` — Transparent technical trade-offs and constraints.
15. `docs/presentation_outline.md` — 15-slide presentation guide for project defense.
16. `docs/final_metrics.md` — Authoritative quantitative project metrics summary.
17. `docs/phase15_completion_report.md` — This authoritative sign-off report.

---

## P. Files Modified in Phase 15

1. `backend/app/db/repositories.py` — Added `delete_simulated_cases()` and `delete_simulated_case_briefs()` to safely purge simulation artifacts while preserving CERT records.
2. `backend/app/services/simulator_service.py` — Integrated simulated case and brief purging into `reset_simulation()`.
3. `backend/app/models/schemas.py` — Added `deleted_cases_count` and `deleted_case_briefs_count` to `SimulationResetResponse`.
4. `backend/app/main.py` — Added root `/health` convenience endpoint.
5. `.env.example` — Updated with complete configuration keys and placeholders.
6. `docs/feature_dictionary.md` — Verified exact 20 production features and marked excluded features.
7. `docs/architecture.md` — Upgraded with comprehensive Mermaid sequence and flow diagrams.
8. `docs/viva_questions.md` — Expanded to 45 authoritative viva defense questions and answers.
9. `README.md` — Substantially updated with complete project overview, architecture, quickstart, and metrics.

---

## Q. Known Limitations & Constraints

1. **Unsupervised Outlier Detection**: Isolation Forest identifies statistical atypicality; it does not measure moral, legal, or criminal intent.
2. **Extreme Class Imbalance**: With threat incidents representing $< 0.2\%$ of user-days, the model is an alert ranker requiring human-in-the-loop triage.
3. **Lexical RAG Retrieval**: TF-IDF provides fast (< 10 ms) local retrieval without external dependencies, but lacks dense semantic embedding capabilities.
4. **Local Deployment**: Configured as a single-node prototype for academic demonstration rather than horizontally distributed cloud infrastructure.

---

## R. Final Project Status & Sign-Off

All requirements of Phase 15 have been fully met, verified, and documented.

**Final Status**:
> **"SentinelAI is hardened, documented, evaluated, reproducible, and ready for final demonstration and viva."**
