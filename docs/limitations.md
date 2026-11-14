# SentinelAI — Honest System Limitations & Technical Trade-Offs

**Transparency Statement**: In an academic project and engineering thesis, discussing limitations demonstrates deep technical maturity and intellectual honesty. SentinelAI is designed as an investigative decision-support platform, not an omniscient automated judge.

---

## 1. Machine Learning Limitations

### 1.1 Anomaly Detection vs. Malicious Intent
The primary model is an unsupervised **Isolation Forest**. Unsupervised models isolate data points that are few and different in feature space. They do **not** know what malice is:
- High activity due to legitimate business needs (e.g., quarterly data backups, software releases, server upgrades) produces large statistical anomalies (false positives).
- A malicious employee who steals a modest number of documents during normal business hours will look statistically normal (false negatives).
- **Takeaway**: Isolation Forest is an alert prioritization filter for human analysts, not a verdict of guilt.

### 1.2 Extreme Class Imbalance & Threshold Sensitivity
In real enterprise environments, true insider attacks occur in less than 0.1% of employee-days. Because the ground-truth prevalence is near zero:
- Setting a contamination threshold of 1.5% means the model will flag approximately 15 outliers per 1,000 days.
- In our test set, the 66 labeled insider events were dispersed along the severity curve, resulting in 0 precision at that arbitrary threshold.
- The model must be tuned via percentile ranking and contextual analyst triage rather than static binary thresholds.

### 1.3 Coarse Temporal Granularity (User-Day Aggregation)
Aggregating telemetry into 24-hour windows obscures micro-temporal event sequences:
- Rapid sequences (e.g., connecting a USB drive, copying a file, and unmounting within 45 seconds) appear simply as daily counts.
- Sophisticated "low-and-slow" exfiltration spanning weeks cannot be captured without longitudinal sequence models (e.g., Recurrent Neural Networks or Hidden Markov Models).

---

## 2. Dataset Limitations (CERT r4.2)

- **Synthetic Origins**: CERT r4.2 was generated synthetically by Carnegie Mellon University SEI researchers. While the statistical distributions model human activity well, synthetic artifacts exist (e.g., rigid scenario patterns and uniform baseline distributions).
- **Static Telemetry Streams**: CERT contains logons, devices, files, emails, and HTTP. Real modern enterprises rely on cloud identity providers (Okta/Azure AD), GitHub commit logs, Slack/Teams chats, and endpoint detection agents (EDR).
- **Absence of Content**: File transfer and email bodies are represented by metadata (size, counts, extension) rather than raw payloads, preventing deep content inspection.

---

## 3. Generative AI (Gemini) Limitations

- **External Dependency**: When live Gemini integration is enabled, the system requires active internet connectivity and valid Google AI Studio credentials. Network latency (~1.5–2.5 s) introduces delays compared to the millisecond ML engine.
- **Hallucination Risk**: Large Language Models can fabricate plausible-sounding explanations or non-existent telemetry facts. While SentinelAI's `<TELEMETRY_EVIDENCE>` framing and strict schema grounding reduce hallucinations, the risk is never zero.
- **Non-Adjudicative Role**: Gemini is restricted to an investigative assistant. It is forbidden from declaring guilt or triggering automated remediation.

---

## 4. Retrieval-Augmented Generation (RAG) Limitations

- **Lexical/Statistical Retrieval**: SentinelAI uses TF-IDF and cosine similarity. While highly performant, lightweight (< 10 ms), and dependency-free, TF-IDF cannot match deep semantic embeddings (e.g., dense vectors from BERT or sentence-transformers) for semantic synonymy or conceptual similarity.
- **Knowledge Boundary**: RAG retrieval quality depends strictly on the indexed documents in `knowledge/`. If a playbook for a specific zero-day vector is absent, the system cannot offer tailored steps.

---

## 5. Architectural & Deployment Limitations

- **Single-Node Prototype**: The architecture runs locally on a single machine. It does not incorporate distributed message buses (Apache Kafka, RabbitMQ) or distributed caches (Redis).
- **In-Process WebSocket Broker**: The WebSocket connection manager runs in-memory within the FastAPI process. Scaling horizontally across multiple worker nodes would require Redis Pub/Sub.
- **MongoDB Configuration**: Built for local standalone MongoDB. A production deployment would require replica sets, TLS mutual authentication, and automated backup snapshots.

---

## 6. Authentication & Security Trade-Offs

- **Client-Side Storage**: JWT access tokens are stored in browser `localStorage` for simplicity in the demo. In high-assurance banking environments, storing tokens in `httpOnly` secure cookies with short expirations and server-side refresh token rotation is necessary to prevent Cross-Site Scripting (XSS) extraction.
- **Single-Factor Authentication**: Current implementation uses email/password authentication without Multi-Factor Authentication (MFA / WebAuthn).
