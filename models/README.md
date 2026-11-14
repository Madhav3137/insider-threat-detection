# Models Directory

This directory stores trained Machine Learning model artifacts, feature encoders, and evaluation metadata.

## Expected Artifacts (Phase 3+)
- `isolation_forest_latest.joblib`: Serialized Scikit-learn Isolation Forest model trained on CERT r4.2 behavioral features.
- `scaler.joblib`: StandardScaler or RobustScaler instance used to normalize feature distributions.
- `feature_names.json`: Ordered list of behavioral features used during training.
- `evaluation_metrics.json`: Precision, Recall, F1-score, and ROC-AUC calculated against labeled CERT insider threat scenarios.

> Note: Serialized model weights (*.joblib, *.pkl) are excluded from version control via `.gitignore`.
