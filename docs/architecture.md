# SentinelAI — End-to-End System Architecture

SentinelAI is an advanced insider threat detection and behavioral analytics platform. It unifies unsupervised machine learning, real-time Security Operations Center (SOC) workflows, case management, and grounded Generative AI reasoning.

---

## 1. Complete System Architecture Diagram

```mermaid
flowchart TD
    %% Telemetry Sources
    subgraph S1["1. Data Ingestion & Behavioral Aggregation"]
        CERT["CERT r4.2 Telemetry<br/>(logon, device, email, http, file)"] --> Ingestion["Ingestion Service<br/>(Batch Pipeline)"]
        SIM["Threat Simulator<br/>(Synthetic Streams)"] --> FeatureEng["Feature Aggregator<br/>(User-Day 24h Window)"]
        Ingestion --> FeatureEng
        FeatureEng --> V20["Authoritative 20 Features Vector<br/>(Zero Target Leakage)"]
    end

    %% Machine Learning Inference
    subgraph S2["2. Machine Learning Anomaly Detection"]
        V20 --> IF["Isolation Forest Primary Model<br/>(200 Trees, Scale-Invariant, Unsupervised)"]
        V20 -.->|"Baseline / Diagnostics"| Scaler["RobustScaler<br/>(Median / IQR Normalization)"]
        IF --> Score["Raw Decision Score [-0.5, +0.5]<br/>Normalized Anomaly Score [0-100]<br/>Severity Tier (Low/Med/High/Critical)"]
    end

    %% Alert & Persistence Layer
    subgraph S3["3. Alerting & Incident Management"]
        Score --> AlertSvc["Alert Service<br/>(Threshold Verification)"]
        AlertSvc --> AlertDB[("MongoDB: alerts")]
        AlertSvc --> WS["WebSocket Broadcaster<br/>(/api/v1/ws)"]
        AlertSvc --> CaseMgr["Case Management Service<br/>(Lifecycle State Machine)"]
        CaseMgr --> CaseDB[("MongoDB: cases & timeline")]
    end

    %% Grounded AI & RAG Subsystem
    subgraph S4["4. Grounded AI Investigation (RAG + Gemini)"]
        CaseMgr --> EvPkg["Structured Evidence Package<br/>(Features, Deviations, Summary)"]
        EvPkg --> RAG["RAG Retrieval Engine<br/>(TF-IDF + Cosine Similarity)"]
        KB[("Knowledge Base Docs<br/>(Playbooks & Policies)")] --> RAG
        RAG --> Citations["Retrieved Knowledge Chunks<br/>(Document IDs, Similarity Scores)"]
        EvPkg --> PromptGen["Prompt Boundary Generator<br/>(&lt;TELEMETRY_EVIDENCE&gt; vs &lt;SECURITY_KNOWLEDGE&gt;)"]
        Citations --> PromptGen
        PromptGen --> Gemini["Google Gemini 2.5 Flash<br/>(Structured Investigation Assistant)"]
        Gemini --> GroundingGuard["Citation & Grounding Shield<br/>(Strips Hallucinated Citations)"]
        GroundingGuard --> BriefDB[("MongoDB: case_investigation_briefs")]
    end

    %% Human Analyst SOC Console
    subgraph S5["5. SOC Analyst Console (React SPA)"]
        WS -->|"Real-time Alerts"| ReactApp["React 19 SOC Frontend<br/>(TailwindCSS Bespoke Cyber UI)"]
        CaseDB -->|"REST API"| ReactApp
        BriefDB -->|"REST API"| ReactApp
        Analyst["Human SOC Analyst<br/>(Role: ANALYST / ADMIN)"] -->|"Triage, Investigate, Resolve"| ReactApp
        ReactApp -->|"Authoritative Resolution<br/>(True Positive / Policy Violation)"| CaseMgr
    end

    %% Styling & Class Definitions
    classDef source fill:#1e293b,stroke:#475569,stroke-width:2px,color:#f8fafc;
    classDef ml fill:#1e1b4b,stroke:#6366f1,stroke-width:2px,color:#e0e7ff;
    classDef alert fill:#064e3b,stroke:#10b981,stroke-width:2px,color:#ecfdf5;
    classDef rag fill:#3b0764,stroke:#a855f7,stroke-width:2px,color:#fae8ff;
    classDef ui fill:#0c4a6e,stroke:#0284c7,stroke-width:2px,color:#e0f2fe;

    class CERT,SIM,Ingestion,FeatureEng,V20 source;
    class Scaler,IF,Score ml;
    class AlertSvc,AlertDB,WS,CaseMgr,CaseDB alert;
    class EvPkg,RAG,KB,Citations,PromptGen,Gemini,GroundingGuard,BriefDB rag;
    class ReactApp,Analyst ui;
```

---

## 2. Real-Time WebSocket Architecture

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as SOC Analyst (Browser)
    participant WS as FastAPI WebSocket Manager (/api/v1/ws)
    participant Sim as Simulator / Ingestion Service
    participant Det as Detection Service (Isolation Forest)
    participant Alert as Alert Service
    participant Repo as MongoDB Alert Repository

    Analyst->>WS: Connect WebSocket (ws://localhost:8000/api/v1/ws)
    WS-->>Analyst: Connection Established (Channel Active)
    
    Sim->>Det: Submit Daily Feature Vector (20 Features)
    Det->>Det: RobustScaler transform & Isolation Forest inference
    Det-->>Alert: Anomaly Detected (Score = 92.4, Severity = CRITICAL)
    
    Alert->>Repo: Persist Alert Document (is_simulated = true / false)
    Repo-->>Alert: Alert Saved (ALT-XXXX)
    
    Alert->>WS: Broadcast Event (ALERT_CREATED, payload=AlertData)
    WS-->>Analyst: JSON Frame Delivered (&lt;10ms)
    Analyst->>Analyst: UI Notification Toaster Pops & Alert Feed Updates
```

---

## 3. Grounded AI Investigation Dataflow (RAG + Gemini)

SentinelAI enforces a strict **Epistemological Boundary**:
- **Telemetry Evidence**: Empirical system facts (what actually happened).
- **Security Knowledge**: General guidelines and playbooks (how to interpret it).

```mermaid
flowchart LR
    subgraph Evidence["Verified Evidence"]
        E1["Anomaly Score: 94.2"]
        E2["USB Connects: 4.0 (+4.0 dev)"]
        E3["Files Copied: 18.0 (+17.8 dev)"]
        E4["After-Hours Login: 2.0 (+2.0 dev)"]
    end

    subgraph RAGKB["RAG Knowledge Engine"]
        Q["Query: usb removable media exfiltration"]
        TFIDF["TF-IDF Vector Space"]
        Chunks["Chunk 1: Removable Media Policy<br/>Chunk 2: Data Exfiltration SOP"]
        Q --> TFIDF --> Chunks
    end

    Evidence --> Prompt["Delimiter-Enforced Prompt<br/>&lt;TELEMETRY_EVIDENCE&gt;...&lt;/TELEMETRY_EVIDENCE&gt;<br/>&lt;RETRIEVED_SECURITY_KNOWLEDGE&gt;...&lt;/RETRIEVED_SECURITY_KNOWLEDGE&gt;"]
    Chunks --> Prompt

    Prompt --> Gemini["Google Gemini 2.5 Flash<br/>(Temperature: 0.2)"]
    Gemini --> CitationsCheck["Citation Verification Engine<br/>(Strips Unretrieved Citations)"]
    CitationsCheck --> Output["Grounded Brief<br/>- Incident Summary<br/>- Verified Deviations<br/>- Grounded Policy Citations<br/>- Recommended Next Steps<br/>- Evidence Gaps"]
```

---

## 4. Authentication & Role-Based Access Control (RBAC)

SentinelAI enforces authorization at the API route layer:

```mermaid
graph TD
    Request["Incoming HTTP Request"] --> JWTEval{"Valid JWT in<br/>Authorization Header?"}
    JWTEval -- "No" --> Ret401["HTTP 401 Unauthorized"]
    JWTEval -- "Yes" --> ExtractRole["Extract Subject & Role<br/>(ADMIN, ANALYST, VIEWER)"]
    
    ExtractRole --> RouteCheck{"Endpoint Requirement"}
    
    RouteCheck -- "Public (/health, /login)" --> AllowPublic["Allow Execution"]
    RouteCheck -- "Authenticated (/cases, /alerts, /model/info)" --> AllowAuth["Allow Execution"]
    
    RouteCheck -- "Analyst Operations<br/>(Case Mutation, AI Investigate)" --> CheckAnalyst{"Role in<br/>[ADMIN, ANALYST]?"}
    CheckAnalyst -- "Yes" --> AllowAnalyst["Execute Operation"]
    CheckAnalyst -- "No (VIEWER)" --> Ret403["HTTP 403 Forbidden"]
    
    RouteCheck -- "Admin Operations<br/>(RAG Upload/Delete, User Role Change)" --> CheckAdmin{"Role == ADMIN?"}
    CheckAdmin -- "Yes" --> AllowAdmin["Execute Operation"]
    CheckAdmin -- "No" --> Ret403
```
