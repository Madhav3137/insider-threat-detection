# SentinelAI — Final Project Presentation Outline

**Presentation Title**: SentinelAI: AI-Based Insider Threat Detection & Behavioral Analytics System  
**Format**: 15 High-Impact Slides for Academic & Technical Defense  

---

### Slide 1: Title & Project Overview
- **Project Title**: SentinelAI — AI-Based Insider Threat Detection & Behavioral Analytics System
- **Presenter**: Project Team
- **Keywords**: Cybersecurity, Unsupervised Anomaly Detection, Isolation Forest, SOC Operations, Grounded GenAI, RAG, Behavioral Analytics

---

### Slide 2: Problem Statement
- The Insider Dilemma: Insiders already possess valid credentials, trusted network access, and legitimate authorizations.
- Traditional perimeter defenses (firewalls, IDS, antivirus) are blind to authorized abuse.
- Security Operations Centers (SOCs) are overwhelmed by millions of daily telemetry events with zero context.

---

### Slide 3: Motivation & Research Objectives
- Detect anomalous behavior across disparate telemetry channels (logons, devices, files, emails, web).
- Provide human-in-the-loop decision support rather than black-box automated blocks.
- Ground AI explanations in enterprise security policies to prevent hallucinations.
- Build an interactive, real-time SOC platform for end-to-end incident triage.

---

### Slide 4: Proposed Solution
- **Multi-Channel Behavioral Feature Aggregation**: 20 authoritative features per user-day.
- **Unsupervised Anomaly Scoring**: RobustScaler + Isolation Forest with contamination thresholding.
- **Incident & Case Management**: Sequential case IDs, audit timelines, and structured resolutions.
- **Grounded AI Assistant**: Local RAG knowledge retrieval paired with Google Gemini 2.5 Flash reasoning.

---

### Slide 5: System Architecture
- *Visual*: High-level Mermaid architecture diagram.
- Ingestion $\to$ 20 Features $\to$ Isolation Forest $\to$ Alert Service $\to$ Case Management $\to$ RAG Knowledge $\to$ Gemini AI $\to$ React SOC UI $\to$ Analyst Resolution.
- Real-time WebSocket event layer delivering updates in $< 10$ ms.

---

### Slide 6: Dataset & Methodology
- **Benchmark**: CMU CERT Insider Threat Dataset r4.2.
- 1,000 synthetic employees, 501 calendar days (2010 to 2011).
- Over 135 Million raw activity logs transformed into 330,452 user-day behavioral vectors.
- Strict chronological split: Train (72.6%), Validation (13.7%), Test (13.8%).

---

### Slide 7: Feature Engineering & Leakage Elimination
- Exactly 20 authoritative features across:
  - Logons (login counts, unique computers, after-hours, weekends)
  - Removable Media (USB connects, disconnects, unique devices, files copied)
  - Communications (external emails, attachments, large emails)
  - Web & Volume (proxy requests, unique domains, total events)
- **Target Leakage Excluded**: `job_search_visits` and `cloud_storage_visits` removed to eliminate synthetic generator bias.

---

### Slide 8: Isolation Forest Anomaly Detection
- Unsupervised tree ensemble (200 trees, max samples 256, contamination 1.5%).
- Recursively isolates outliers; anomalies exhibit significantly shorter average path lengths.
- Scores normalized into 0–100 scale categorized into Low, Medium, High, and Critical severity tiers.

---

### Slide 9: Real-Time SOC Dashboard
- Real-time alert streaming over WebSockets.
- Executive KPI cards: Total Alerts, Active Anomalies, Open Cases, Monitored Users.
- Anomaly severity radar charts, recent alerts feed, and interactive user drill-downs.

---

### Slide 10: Case Management & Audit Trails
- State machine lifecycle: `OPEN` $\to$ `INVESTIGATING` $\to$ `RESOLVED` $\to$ `CLOSED`.
- Sequential case numbering (`CASE-0001`, `CASE-0002`).
- Immutable timeline tracking every action, note, and alert link with user attribution.
- Authoritative analyst resolution types (`TRUE_POSITIVE`, `POLICY_VIOLATION`, `BENIGN_ANOMALY`).

---

### Slide 11: Grounded AI Investigation (RAG + Gemini)
- Separation of Concerns: Telemetry Evidence (verified facts) vs. Security Knowledge (interpretation guidelines).
- Local RAG retrieval using TF-IDF and cosine similarity across 37 indexed policy chunks.
- Delimiter-enforced prompts (`<TELEMETRY_EVIDENCE>`, `<RETRIEVED_SECURITY_KNOWLEDGE>`).
- Server-side grounding shield verifying and stripping hallucinated citations.

---

### Slide 12: Real-Time Detection & Threat Simulator
- Live multi-action simulation scenarios (Normal, After-Hours, USB Copy, Multi-Action Exfiltration).
- Progressive 5-step behavioral deviation accumulation.
- Clear distinction: Simulated records strictly tagged `is_simulated: true` and prefixed `SIM_`.
- Non-destructive demo reset: purges simulator artifacts while leaving real CERT data 100% intact.

---

### Slide 13: Empirical Evaluation Results
- **ROC-AUC**: **0.8215** on holdout test partition (45,460 user-days).
- **PR-AUC**: **0.00467** (3.2x lift over 0.00145 baseline prevalence).
- **Inference Latency**: **16.4 ms** for Isolation Forest; **9.2 ms** for RAG retrieval.
- **Test Suite**: **245 automated tests passing**; production frontend build in **335 ms**.

---

### Slide 14: Technical Limitations & Trade-Offs
- Anomaly detection measures statistical divergence, not moral or criminal intent.
- Extreme class imbalance ($< 0.2\%$) demands alert prioritization rather than autonomous punishment.
- Local TF-IDF is lexical; future iterations will adopt dense transformer embeddings.
- Prototype is single-node; enterprise scale would require distributed Kafka/Redis pipelines.

---

### Slide 15: Conclusion & Future Scope
- **Conclusion**: SentinelAI delivers a stable, reproducible, and defensible SOC insider threat platform combining ML prioritization with grounded GenAI reasoning.
- **Future Work**:
  - Dense neural embeddings for semantic RAG retrieval.
  - Deep sequence modeling (LSTM / Transformer) for multi-week session tracking.
  - Enterprise SIEM integrations (Splunk, Elastic) and multi-factor authentication (MFA).
