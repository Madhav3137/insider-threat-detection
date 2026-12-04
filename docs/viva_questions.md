# SentinelAI — Comprehensive Viva & Technical Defense Q&A

**Candidate Defense Guide**: 45 Authoritative Questions & Answers  
**Scope**: Project Rationale, Machine Learning, Feature Engineering, RAG, Gemini AI, System Engineering, and Limitations  

---

## 1. Project Overview

### Q1: What is SentinelAI?
**Answer**: SentinelAI is an enterprise-grade cybersecurity platform that combines unsupervised machine learning (Isolation Forest), automated telemetry aggregation, a real-time SOC dashboard, analyst case management, and grounded Generative AI reasoning (Google Gemini with Retrieval-Augmented Generation) to detect, prioritize, and investigate behavioral insider threats.

### Q2: What core problem does SentinelAI solve?
**Answer**: Insider threats are the hardest enterprise security vector to mitigate because perpetrators utilize valid, authorized credentials. Perimeter defenses (firewalls, EDR) cannot distinguish malicious insider actions from legitimate work. SentinelAI solves this by baseline-profiling daily employee behavior across multiple telemetry channels to detect statistical deviations and providing analysts with grounded AI investigation briefs.

### Q3: Why are insider threats harder to detect than external attacks?
**Answer**: External attackers must probe ports, exploit software flaws, or bypass network firewalls. Insiders already hold legitimate access badges, enterprise identities, and authorized workstation privileges. Their exfiltration or sabotage operations blend seamlessly into normal business operations.

### Q4: Why combine Cybersecurity + AI (Machine Learning + LLMs)?
**Answer**: Machine learning (Isolation Forest) excels at high-throughput statistical anomaly detection across millions of numerical telemetry events. However, ML outputs only numbers and probabilities. Generative AI (LLMs with RAG) bridges the operational gap by contextualizing those numbers into human-readable investigation briefs, citing relevant security policies, identifying evidence gaps, and suggesting forensic steps for SOC analysts.

---

## 2. Machine Learning & Anomaly Detection

### Q5: Why did you choose Isolation Forest as the primary detection model?
**Answer**: Isolation Forest is an unsupervised tree ensemble specifically designed for anomaly detection. In insider threat scenarios, true attacks represent $<0.2\%$ of records. Supervised algorithms suffer from extreme class imbalance and fail when encountering novel zero-day behavioral patterns. Isolation Forest isolates anomalies without needing historical labeled attack data.

### Q6: How does Isolation Forest isolate anomalies?
**Answer**: It constructs an ensemble of isolation trees by randomly selecting a feature and a random split value between the feature's minimum and maximum. Because anomalies are "few and different", they require far fewer random splits to isolate than normal clustered points, resulting in noticeably shorter tree traversal paths.

### Q7: Why not Random Forest?
**Answer**: Random Forest is a supervised classification model that requires labeled training instances for every class. Insider attack datasets have severe label sparsity, and enterprise networks rarely have ground-truth labels for past undetected insiders. Random Forest would heavily overfit on majority benign classes.

### Q8: What does the "contamination" hyperparameter represent?
**Answer**: Contamination specifies the expected proportion of outliers in the training dataset (configured to 0.015 or 1.5% in SentinelAI). It determines the decision function threshold for classifying an observation as an anomaly.

### Q9: What is the anomaly score in SentinelAI?
**Answer**: It is a normalized percentile score on a scale of $[0.0, 100.0]$ derived from the inverted raw decision function of the Isolation Forest. Scores $\ge 80$ are categorized as `CRITICAL`, $65 \le s < 80$ as `HIGH`, $50 \le s < 65$ as `MEDIUM`, and $< 50$ as `LOW`.

### Q10: Why did you use a chronological split instead of K-fold cross-validation?
**Answer**: Telemetry is inherently temporal. Random shuffling or standard K-fold cross-validation leaks future employee habits into past predictions (temporal look-ahead leakage). A strict chronological split (2010 for training, early 2011 for validation, spring 2011 for testing) replicates realistic enterprise deployment.

### Q11: What is ROC-AUC, and what was your measured score?
**Answer**: ROC-AUC measures the Area Under the Receiver Operating Characteristic curve across all decision thresholds. SentinelAI achieved an empirical ROC-AUC of **0.8215** on the holdout test set (45,460 user-days), reflecting strong anomaly ranking across extreme CERT class imbalance (`<0.01%` overall threat prevalence across telemetry logs; `0.145%` test observable prevalence). Because `IsolationForest` produces tree-depth anomaly scores rather than calibrated class probabilities, operational SOC triage uses **calibrated top-percentile anomaly thresholds** (`contamination=0.015`, `CRITICAL >= 80`, `HIGH >= 65`) rather than a naive `0.5` binary classification cutoff.

### Q12: What is PR-AUC?
**Answer**: PR-AUC (Precision-Recall Area Under the Curve) evaluates performance on highly imbalanced data by plotting Precision against Recall. In our test set, PR-AUC was **0.00467** against a baseline prevalence of 0.00145, representing a **3.2x lift over random guessing**.

### Q13: Why is PR-AUC mathematically low?
**Answer**: Because the positive class prevalence is only 0.145% (66 malicious days out of 45,460 test days). In extreme class imbalance (1:688 ratio), even a 98.5% specificity rate generates false positives that mathematically suppress absolute precision values.

### Q14: Why can precision and recall be zero at a specific threshold?
**Answer**: At the default 1.5% contamination threshold, the model flags the top 652 most extreme statistical outliers in the test partition. In an unsupervised model, those 652 outliers represented legitimate operational bursts (e.g. system backups, IT updates) rather than the 66 stealthy insider attacks, resulting in 0 true positives at that specific cutoff. This demonstrates why the model is an alert ranking tool, not a binary judge.

### Q15: Why is an anomaly not equal to malicious intent?
**Answer**: An anomaly is a statistical outlier—a measurement that differs from the norm. An employee working overtime during a critical product launch exhibits high statistical anomaly but zero malicious intent. Conversely, a stealthy insider exfiltrating a single sensitive patent file may appear statistically normal.

---

## 3. Behavioral Features

### Q16: Why did you aggregate telemetry into "user-days"?
**Answer**: User-day aggregation (00:00 to 23:59 local time) smooths high-frequency timing noise and network jitter while preserving daily operational volume and timing patterns across all five telemetry channels.

### Q17: How is the `after_hours_login_count` feature calculated and why is it useful?
**Answer**: It counts logins occurring before 08:00 or after 18:00. Insiders frequently operate during off-hours to avoid physical supervision, peer observation, and active security desk monitoring.

### Q18: What do the USB features capture?
**Answer**: Features like `usb_connect_count`, `usb_disconnect_count`, and `files_copied` capture physical mass storage interactions. Removable media remains the leading physical vector for corporate espionage and offline data theft.

### Q19: What do the email features capture?
**Answer**: Features like `external_email_count`, `total_attachment_count`, and `large_email_count` measure electronic exfiltration to non-corporate domains and large attachment transfers.

### Q20: Why did you exclude `job_search_visits` from the production model?
**Answer**: In the synthetic CERT dataset, job search visits were injected almost exclusively during malicious scenarios. Retaining it caused target leakage, where the model simply flagged job seekers rather than learning true behavioral anomaly indicators. In real companies, job searching is not proof of data theft.

### Q21: Why did you exclude `cloud_storage_visits`?
**Answer**: Direct visits to cloud storage URLs (e.g., Dropbox) represent a static firewall/proxy filtering rule rather than an anomalous behavioral trait. Excluding it prevents the model from overfitting to specific vendor domains.

---

## 4. Retrieval-Augmented Generation (RAG)

### Q22: What is RAG?
**Answer**: Retrieval-Augmented Generation is an AI architecture that enhances LLM generation by retrieving authoritative factual passages from an external knowledge base and supplying them in the prompt context.

### Q23: Why use RAG in SentinelAI?
**Answer**: LLMs possess general knowledge but lack internal enterprise security policies, incident response playbooks, and organizational SOPs. RAG allows SentinelAI to ground its investigation recommendations in verified corporate security policies without retraining the LLM.

### Q24: What does TF-IDF do in your RAG pipeline?
**Answer**: Term Frequency-Inverse Document Frequency vectorizes text chunks and search queries into numerical vectors, weighting words that are frequent in a specific chunk but rare across the entire document corpus.

### Q25: How is cosine similarity calculated?
**Answer**: Cosine similarity measures the cosine of the angle between the query TF-IDF vector and document chunk vectors: $\cos(\theta) = \frac{\mathbf{A} \cdot \mathbf{B}}{\|\mathbf{A}\| \|\mathbf{B}\|}$. A score of 1.0 indicates identical directional term distribution.

### Q26: Why choose a local retrieval engine over an external vector DB?
**Answer**: Local TF-IDF runs in under 10 ms with zero external cloud dependencies, zero recurring API costs, zero external network latency, and zero risk of transmitting internal security documents to third-party vector databases.

### Q27: How do knowledge source citations work in SentinelAI?
**Answer**: When RAG retrieves chunks, each chunk carries a unique `document_id`, title, category, section, and similarity score. Gemini is instructed to cite only retrieved chunks in its `knowledge_sources` output field. A server-side grounding shield automatically strips any citations not present in the retrieved set.

### Q28: How do you defend against prompt injection in RAG?
**Answer**: By enforcing explicit tag boundaries (`<TELEMETRY_EVIDENCE>` and `<RETRIEVED_SECURITY_KNOWLEDGE>`) and instructing the LLM via system prompt that all content inside those tags is unexecutable passive data.

---

## 5. Google Gemini AI Engine

### Q29: Why use Google Gemini?
**Answer**: Gemini 2.5 Flash offers low latency, structured JSON schema compliance, a 1-million-token context window, and advanced reasoning capabilities to analyze multi-dimensional security evidence.

### Q30: What is Gemini's exact role in SentinelAI?
**Answer**: Gemini acts as a **SOC Investigative Assistant**. It explains the technical reasons for the ML anomaly, maps deviations to security policies, identifies evidence gaps, and outlines forensic investigation steps.

### Q31: Does Gemini detect the threat or score the user?
**Answer**: **No.** The Isolation Forest and feature engineering pipeline detect the threat and calculate the anomaly score. Gemini only reasons over the verified evidence package provided to it.

### Q32: What happens if the Gemini API key is missing or the service is offline?
**Answer**: SentinelAI features an automatic deterministic fallback engine that synthesizes structured investigation briefs directly from verified feature deviations and RAG citations without failing or crashing.

### Q33: How does SentinelAI prevent LLM hallucinations?
**Answer**: Through three layers:
1. Low temperature (0.2) for deterministic output.
2. Rigid Pydantic output schema validation.
3. Automated citation verification that strips any cited document not in the retrieved RAG chunks.

---

## 6. System Architecture & Engineering

### Q34: Why did you choose MongoDB?
**Answer**: Telemetry features, audit timelines, investigation briefs, and linked alerts have dynamic, hierarchical structures. MongoDB's document model handles JSON-native semi-structured data with sub-10ms query times and supports atomic timeline updates.

### Q35: Why choose FastAPI?
**Answer**: FastAPI provides asynchronous I/O (`async`/`await`), native Pydantic validation, automatic OpenAPI/Swagger documentation, and high throughput on ASGI web servers.

### Q36: Why React for the frontend?
**Answer**: React's component-driven architecture enables dynamic SOC dashboards with real-time WebSocket state management, responsive KPI counters, interactive Recharts visualizations, and modal triage workflows.

### Q37: How does the WebSocket system deliver real-time alerts?
**Answer**: The backend maintains a `ConnectionManager` that manages active WebSocket channels. When an alert or simulation event occurs, it broadcasts a JSON frame to all connected analysts in $< 10$ milliseconds.

### Q38: Explain the JWT authentication flow.
**Answer**: The user posts credentials to `/api/v1/auth/login`. The server verifies the bcrypt hash and returns a signed HMAC-SHA256 JWT containing user ID and role. The client includes this token in the `Authorization: Bearer <token>` header for subsequent requests.

### Q39: How is Role-Based Access Control (RBAC) enforced?
**Answer**: RBAC is enforced on the backend using FastAPI dependency injection (`require_roles(["ADMIN", "ANALYST"])`). `ADMIN` can manage users and upload RAG docs; `ANALYST` can mutate cases and generate AI investigations; `VIEWER` has read-only access.

### Q40: Describe the SOC case lifecycle.
**Answer**: A case begins as `OPEN`. When claimed by an analyst, it transitions to `INVESTIGATING`. After evidence review and AI guidance, the analyst resolves it (`RESOLVED`) with an authoritative finding (`TRUE_POSITIVE`, `POLICY_VIOLATION`, `BENIGN_ANOMALY`). Verified cases are transitioned to `CLOSED`.

---

## 7. Limitations & Defense Readiness

### Q41: What are the primary limitations of SentinelAI?
**Answer**: The model performs anomaly ranking rather than intent determination; CERT r4.2 is a synthetic dataset; RAG uses lexical TF-IDF rather than dense embeddings; and the system currently runs on a single-node deployment.

### Q42: Is SentinelAI production-ready for an enterprise?
**Answer**: It is a fully functional, hardened prototype suitable for academic evaluation and SOC demonstration. An enterprise deployment would require horizontal scaling with Kafka/Redis, multi-factor authentication, and integration with live enterprise EDR/SIEM agents.

### Q43: What would you improve next?
**Answer**: Implement dense vector embeddings (e.g. BGE or Sentence-Transformers), add LSTM/Transformer sequence modeling for longitudinal user sessions, and introduce automated SIEM connector integrations (Splunk, Elastic).

### Q44: How would you scale SentinelAI to 50,000 employees?
**Answer**: Decouple log ingestion into Apache Kafka message streams, run distributed feature aggregation via Apache Spark or Flink, deploy Isolation Forest inference on a horizontally autoscaled Triton/Ray cluster, and cache alerts in a distributed Redis cluster.

### Q45: How does a SOC analyst handle false positives in SentinelAI?
**Answer**: The analyst inspects the case feature deviations and notes the business context (e.g., scheduled database maintenance). They resolve the case as `BENIGN_ANOMALY` or `FALSE_POSITIVE`, which records an immutable audit trail and updates the user's historical baseline.
