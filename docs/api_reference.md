# SentinelAI — REST API Reference Manual

**Base URL**: `http://localhost:8000/api/v1`  
**Interactive Swagger UI**: `http://localhost:8000/docs`  
**ReDoc**: `http://localhost:8000/redoc`  
**Protocol**: HTTP/1.1 with JSON payloads; WebSocket for real-time streams  

---

## Authentication & Headers

Protected endpoints require the standard Bearer Token Authorization header:

```http
Authorization: Bearer <access_token>
```

---

## 1. System Health & Diagnostics

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | None | Top-level server health and service status |
| `GET` | `/api/v1/health` | Public | None | Detailed component readiness (ML Model, MongoDB, Gemini) |

---

## 2. Authentication & Identity Management (`/api/v1/auth`)

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/auth/register` | Public | None | Registers a new user account (returns JWT token and profile) |
| `POST` | `/auth/login` | Public | None | Authenticates with email & password (returns JWT access token) |
| `GET` | `/auth/me` | Yes | Any | Returns currently authenticated user identity and role |
| `POST` | `/auth/logout` | Yes | Any | Invalidates current client session |

---

## 3. User & RBAC Management (`/api/v1/users`)

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/users` | Yes | ADMIN | Lists all registered user accounts |
| `GET` | `/users/{id}` | Yes | Any | Fetches user profile by ID |
| `PATCH` | `/users/{id}/role` | Yes | ADMIN | Updates user role (`ADMIN`, `ANALYST`, `VIEWER`) |
| `PATCH` | `/users/{id}/status` | Yes | ADMIN | Activates or deactivates user account |

---

## 4. Machine Learning & Anomaly Detection (`/api/v1`)

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/model/info` | Yes | Any | Returns Isolation Forest hyperparameters, scaler info, and 20 features |
| `POST` | `/detection/predict` | Yes | Any | Evaluates a single 20-feature user-day vector and returns anomaly score |

---

## 5. Alert Management (`/api/v1/alerts`)

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/alerts` | Yes | Any | Lists alerts with filtering by severity, status, source (`CERT`/`SIMULATOR`) |
| `GET` | `/alerts/{id}` | Yes | Any | Retrieves full alert details including key feature deviations |
| `PATCH` | `/alerts/{id}/status` | Yes | ANALYST+ | Updates alert status (`NEW`, `INVESTIGATING`, `DISMISSED`) |
| `GET` | `/alerts/stats/summary` | Yes | Any | Aggregated alert statistics by severity and status |

---

## 6. SOC Case Management (`/api/v1/cases`)

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/cases` | Yes | Any | Lists cases with pagination, search, status, and severity filters |
| `POST` | `/cases` | Yes | ANALYST+ | Creates a new investigation case |
| `GET` | `/cases/stats` | Yes | Any | Aggregates case counts across statuses, severities, and sources |
| `GET` | `/cases/{id}` | Yes | Any | Retrieves complete case details, linked alerts, notes, and timeline |
| `PATCH` | `/cases/{id}/status` | Yes | ANALYST+ | Transitions case status (`OPEN`, `INVESTIGATING`, `CLOSED`) |
| `PATCH` | `/cases/{id}/assign` | Yes | ANALYST+ | Assigns or reassigns case to a SOC analyst |
| `POST` | `/cases/{id}/notes` | Yes | ANALYST+ | Appends an analyst investigation note to the audit timeline |
| `POST` | `/cases/{id}/alerts/{alert_id}` | Yes | ANALYST+ | Links an alert to the case (updates case source and users) |
| `DELETE`| `/cases/{id}/alerts/{alert_id}` | Yes | ANALYST+ | Unlinks an alert from the case |
| `POST` | `/cases/{id}/resolve` | Yes | ANALYST+ | Resolves case with authoritative finding (`TRUE_POSITIVE`, etc.) |
| `POST` | `/cases/{id}/close` | Yes | ANALYST+ | Closes case after resolution verification |
| `POST` | `/cases/{id}/reopen` | Yes | ANALYST+ | Reopens a closed case with mandatory audit reason |

---

## 7. Grounded AI Case Investigation (`/api/v1/cases`)

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/cases/{id}/investigate` | Yes | ANALYST+ | Orchestrates RAG retrieval and Gemini grounded brief generation |
| `GET` | `/cases/{id}/investigate` | Yes | Any | Retrieves previously generated and cached investigation brief |

---

## 8. RAG Security Knowledge Base (`/api/v1/rag`)

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/rag/health` | Yes | Any | Status of vector store, total documents, and indexed chunks |
| `POST` | `/rag/documents` | Yes | ADMIN | Uploads and indexes a new security policy or playbook (.md, .pdf, .txt) |
| `GET` | `/rag/documents` | Yes | Any | Lists indexed knowledge documents with category filtering |
| `GET` | `/rag/documents/{id}` | Yes | Any | Retrieves document metadata and chunk details |
| `DELETE`| `/rag/documents/{id}` | Yes | ADMIN | Deletes document and purges its chunks from vector index |
| `POST` | `/rag/search` | Yes | Any | Executes TF-IDF cosine similarity search across knowledge chunks |

---

## 9. Threat Simulation Engine (`/api/v1/simulator`)

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/simulator/scenarios` | Yes | Any | Lists available threat simulation scenario templates |
| `POST` | `/simulator/run` | Yes | ANALYST+ | Executes single-batch simulation scenario |
| `POST` | `/simulator/live` | Yes | ANALYST+ | Runs progressive 5-step behavioral simulation with real-time updates |
| `POST` | `/simulator/reset` | Yes | ANALYST+ | Safely purges simulated alerts and cases (preserves CERT data) |

---

## 10. Data Ingestion (`/api/v1/ingestion`)

| Method | Endpoint | Auth | Role | Description |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/ingestion/upload` | Yes | ADMIN | Uploads raw CERT CSV files for batch processing |
| `GET` | `/ingestion/jobs` | Yes | Any | Lists status of background data ingestion jobs |
| `GET` | `/ingestion/jobs/{id}` | Yes | Any | Retrieves progress details for a specific ingestion job |

---

## 11. Real-Time WebSocket (`/api/v1/ws`)

| Protocol | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `WS` | `/api/v1/ws` | Token | Live WebSocket feed broadcasting `ALERT_CREATED`, `SIMULATION_STEP`, `CASE_UPDATED` |
