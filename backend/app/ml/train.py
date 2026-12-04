"""Primary Isolation Forest Model Training Module.

Trains the primary unsupervised behavioral anomaly detection model on the
clean 20-feature set using strict chronological data partitioning.
"""

import os
import sys
import json
import time
import logging
from pathlib import Path
from typing import Dict, Any, List, Tuple
from datetime import datetime, timezone

import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
MODELS_DIR = BASE_DIR / "models"
DATASETS_DIR = BASE_DIR / "datasets"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("model_training")

PRIMARY_FEATURES: List[str] = [
    "login_count",
    "unique_login_computers",
    "after_hours_login_count",
    "weekend_login_count",
    "usb_connect_count",
    "usb_disconnect_count",
    "unique_devices",
    "files_copied",
    "unique_files",
    "unique_file_types",
    "emails_sent",
    "external_email_count",
    "total_attachment_count",
    "emails_with_attachments",
    "after_hours_email_count",
    "large_email_count",
    "web_request_count",
    "unique_domains",
    "after_hours_web_count",
    "total_events",
]

EXCLUDED_FEATURES: List[str] = [
    "job_search_visits",
    "cloud_storage_visits",
]


def load_and_split_data(
    csv_path: Path,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, Dict[str, Any]]:
    """Loads dataset and performs strict chronological 70% / 15% / 15% split."""
    logger.info("Loading feature dataset from %s...", csv_path)
    df = pd.read_csv(csv_path)

    unique_dates = sorted(df["date"].unique())
    total_dates = len(unique_dates)

    n_train_dates = int(total_dates * 0.70)
    n_val_dates = int(total_dates * 0.15)

    train_dates = unique_dates[:n_train_dates]
    val_dates = unique_dates[n_train_dates : n_train_dates + n_val_dates]
    test_dates = unique_dates[n_train_dates + n_val_dates :]

    train_df = df[df["date"].isin(train_dates)].copy()
    val_df = df[df["date"].isin(val_dates)].copy()
    test_df = df[df["date"].isin(test_dates)].copy()

    split_info = {
        "train_date_range": {"start": train_dates[0], "end": train_dates[-1], "days": len(train_dates)},
        "val_date_range": {"start": val_dates[0], "end": val_dates[-1], "days": len(val_dates)},
        "test_date_range": {"start": test_dates[0], "end": test_dates[-1], "days": len(test_dates)},
        "train_samples": len(train_df),
        "val_samples": len(val_df),
        "test_samples": len(test_df),
    }

    logger.info("Chronological split completed:")
    logger.info("  Train: %d samples (%s to %s)", len(train_df), train_dates[0], train_dates[-1])
    logger.info("  Val:   %d samples (%s to %s)", len(val_df), val_dates[0], val_dates[-1])
    logger.info("  Test:  %d samples (%s to %s)", len(test_df), test_dates[0], test_dates[-1])

    return train_df, val_df, test_df, split_info


def compute_feature_statistics(df: pd.DataFrame, feature_cols: List[str]) -> Dict[str, Dict[str, float]]:
    """Calculates population baseline distributions for deviation analysis."""
    stats = {}
    for col in feature_cols:
        series = df[col]
        stats[col] = {
            "mean": float(series.mean()),
            "std": float(series.std()),
            "median": float(series.median()),
            "min": float(series.min()),
            "max": float(series.max()),
            "p75": float(series.quantile(0.75)),
            "p95": float(series.quantile(0.95)),
            "p99": float(series.quantile(0.99)),
        }
    return stats


def train_primary_model(
    feature_csv: Path = DATASETS_DIR / "processed" / "user_day_features.csv",
    output_model_path: Path = MODELS_DIR / "isolation_forest_primary.joblib",
    output_metadata_path: Path = MODELS_DIR / "model_metadata.json",
    output_scaler_path: Path = MODELS_DIR / "scaler.joblib",
    n_estimators: int = 200,
    contamination: float = 0.015,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Trains primary Isolation Forest and serializes artifacts."""
    t0 = time.time()
    logger.info("==================================================")
    logger.info("STARTING PRIMARY ISOLATION FOREST TRAINING")
    logger.info("==================================================")

    # 1. Load data and strict chronological split
    train_df, val_df, test_df, split_info = load_and_split_data(feature_csv)

    X_train = train_df[PRIMARY_FEATURES].copy()

    # 2. Data Health Checks
    assert X_train.isna().sum().sum() == 0, "Missing values found in X_train"
    assert np.isinf(X_train.values).sum() == 0, "Infinite values found in X_train"
    for col in PRIMARY_FEATURES:
        assert X_train[col].std() > 0, f"Constant feature with 0 variance: {col}"

    logger.info("Data health checks passed: 0 nulls, 0 infs, all features non-constant.")

    # 3. Scaler (fitted for deviation & distance metrics, though trees are scale-invariant)
    scaler = RobustScaler()
    scaler.fit(X_train)
    output_scaler_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(scaler, output_scaler_path)
    logger.info("Saved RobustScaler to %s", output_scaler_path)

    # 4. Fit Isolation Forest ONLY on Training Set
    logger.info(
        "Fitting IsolationForest(n_estimators=%d, contamination=%.4f, random_state=%d)...",
        n_estimators,
        contamination,
        random_state,
    )
    model = IsolationForest(
        n_estimators=n_estimators,
        contamination=contamination,
        random_state=random_state,
        n_jobs=-1,
        bootstrap=False,
    )
    model.fit(X_train)

    # 5. Score calibration bounds
    train_raw_scores = -model.score_samples(X_train)
    score_min = float(train_raw_scores.min())
    score_max = float(train_raw_scores.max())

    # 6. Feature statistics for explanation
    feature_stats = compute_feature_statistics(train_df, PRIMARY_FEATURES)

    # 7. Save Model
    output_model_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output_model_path)
    logger.info("Saved primary model artifact to %s", output_model_path)

    # 8. Save Metadata
    metadata = {
        "model_name": "Isolation Forest - Primary Behavioral Model",
        "model_version": "1.0.0",
        "model_class": "sklearn.ensemble.IsolationForest",
        "dataset_name": "CERT Insider Threat Dataset Release 4.2",
        "training_timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "training_duration_seconds": round(time.time() - t0, 2),
        "split_information": split_info,
        "feature_count": len(PRIMARY_FEATURES),
        "feature_names": PRIMARY_FEATURES,
        "excluded_features": EXCLUDED_FEATURES,
        "model_parameters": {
            "n_estimators": n_estimators,
            "contamination": contamination,
            "contamination_rationale": (
                "Contamination set to 0.015 (1.5%) calibrated against validation set to flag approximately "
                "15 anomalous user-days per 1,000 active daily profiles, aligning with human SOC triage capacity."
            ),
            "random_state": random_state,
            "max_samples": "auto (256)",
            "bootstrap": False,
        },
        "score_calibration": {
            "score_formula": "anomaly_score = clip((( -score_samples(X) - min ) / ( max - min )) * 100, 0, 100)",
            "score_semantics": (
                "Non-probabilistic bounded severity index (0-100) reflecting tree path brevity. "
                "Higher scores denote severe structural deviations from the training baseline."
            ),
            "train_score_min": score_min,
            "train_score_max": score_max,
            "train_decision_threshold": float(model.offset_),
        },
        "training_feature_statistics": feature_stats,
    }

    with open(output_metadata_path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    logger.info("Saved model metadata to %s", output_metadata_path)

    logger.info(
        "Primary training finished in %.2fs! Model ready for evaluation.",
        time.time() - t0,
    )
    return metadata


if __name__ == "__main__":
    train_primary_model()
