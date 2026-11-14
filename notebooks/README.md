# Jupyter Notebooks Directory

This directory contains research, exploratory data analysis (EDA), and iterative machine learning experiments.

## Planned Notebooks Roadmap
1. `01_cert_data_exploration.ipynb`:
   - Inspect CERT r4.2 logs (`logon.csv`, `device.csv`, `email.csv`, `file.csv`, `http.csv`).
   - Identify data distributions, missing values, timestamps, and user activity patterns.
2. `02_feature_engineering.ipynb`:
   - Aggregate event logs into per-user-per-day/per-week behavioral feature vectors.
   - Extract anomalies: after-hours logins, removable drive writes, outbound external email volume.
3. `03_isolation_forest_training.ipynb`:
   - Train and tune Scikit-learn `IsolationForest`.
   - Analyze contamination rates and threshold tuning.
   - Evaluate against labeled ground truth threats from CERT scenario descriptions.
