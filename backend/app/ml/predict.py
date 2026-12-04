"""Inference and Scoring Module for Primary Isolation Forest.

Loads the trained Isolation Forest and produces bounded non-probabilistic
anomaly scores (0-100), binary classification flags, and feature
deviation breakdowns against training population baselines.

Note on feature scaling:
    ``IsolationForest`` builds axis-aligned random decision trees whose
    partitioning is invariant to monotonic per-feature linear scaling. Both
    training (``train.py``) and inference (``predict_dataframe``) operate on
    the unscaled 20-feature vector so tree thresholds stay consistent; the
    bundled ``RobustScaler`` artifact and ``scale_features()`` helper are
    preserved for auxiliary diagnostics and downstream distance-based methods.
"""

import os
import sys
import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple

import joblib
import pandas as pd
import numpy as np

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent.parent.parent
MODELS_DIR = BASE_DIR / "models"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("predict")


class InsiderThreatPredictor:
    """Inference engine for Isolation Forest insider threat scoring."""

    def __init__(
        self,
        model_path: Path = MODELS_DIR / "isolation_forest_primary.joblib",
        metadata_path: Path = MODELS_DIR / "model_metadata.json",
        scaler_path: Optional[Path] = MODELS_DIR / "scaler.joblib",
    ):
        self.model_path = Path(model_path).resolve()
        self.metadata_path = Path(metadata_path).resolve()
        self.scaler_path = Path(scaler_path).resolve() if scaler_path else None

        if not self.model_path.exists():
            raise FileNotFoundError(f"Model file not found: {self.model_path}")
        if not self.metadata_path.exists():
            raise FileNotFoundError(f"Metadata file not found: {self.metadata_path}")

        self.model = joblib.load(self.model_path)
        with open(self.metadata_path, "r", encoding="utf-8") as f:
            self.metadata = json.load(f)

        self.scaler = None
        if self.scaler_path and self.scaler_path.exists():
            self.scaler = joblib.load(self.scaler_path)
            logger.info("Loaded scaler from %s.", self.scaler_path.name)

        self.feature_names = self.metadata["feature_names"]
        self.calibration = self.metadata["score_calibration"]
        self.s_min = self.calibration["train_score_min"]
        self.s_max = self.calibration["train_score_max"]
        self.feature_stats = self.metadata["training_feature_statistics"]

        logger.info(
            "Loaded model %s with %d features.",
            self.metadata["model_name"],
            len(self.feature_names),
        )

    def scale_features(self, df: pd.DataFrame) -> Optional[np.ndarray]:
        """Scales the 20 primary features using the fitted RobustScaler.

        Provided for auxiliary distance-based diagnostics and backward
        compatibility; deliberately omitted in ``predict_dataframe()`` because
        Isolation Forest decision trees are invariant to monotonic linear scaling.
        """
        if self.scaler is not None:
            missing_cols = [c for c in self.feature_names if c not in df.columns]
            if missing_cols:
                raise ValueError(f"Input DataFrame is missing required features: {missing_cols}")
            return self.scaler.transform(df[self.feature_names])
        return None

    def predict_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """Runs batch prediction on a DataFrame containing the 20 primary features.
        
        Returns:
            DataFrame containing user_id, date, raw_model_output, anomaly_flag,
            anomaly_score (0-100), and original behavioral feature columns.
        """
        missing_cols = [c for c in self.feature_names if c not in df.columns]
        if missing_cols:
            raise ValueError(f"Input DataFrame is missing required features: {missing_cols}")

        # Pass unscaled features to match train.py: scale_features() is intentionally
        # omitted here because Isolation Forest decision trees split on raw value
        # ordering and are mathematically scale-invariant under RobustScaler.
        X = df[self.feature_names].copy()

        # 1. Raw decision: -1 (anomaly) or 1 (normal)
        raw_output = self.model.predict(X)
        anomaly_flag = raw_output == -1

        # 2. Raw isolation score: -score_samples(X) (higher = more anomalous)
        raw_scores = -self.model.score_samples(X)

        # 3. Normalized Anomaly Score (0 to 100)
        # Formula: clip(((raw_score - s_min) / (s_max - s_min)) * 100, 0, 100)
        # NOTE: This is an anomaly severity index reflecting tree path brevity, NOT a probability.
        score_range = max(1e-6, self.s_max - self.s_min)
        scaled_scores = np.clip(((raw_scores - self.s_min) / score_range) * 100.0, 0.0, 100.0)

        result_df = pd.DataFrame({
            "user_id": df["user_id"].values if "user_id" in df.columns else range(len(df)),
            "date": df["date"].values if "date" in df.columns else "",
            "raw_model_output": raw_output,
            "anomaly_flag": anomaly_flag,
            "anomaly_score": np.round(scaled_scores, 2),
            "raw_isolation_score": np.round(raw_scores, 4),
        })

        # Append feature columns for contextual inspection
        for col in self.feature_names:
            result_df[col] = df[col].values

        return result_df

    def explain_record(self, record: pd.Series) -> List[Dict[str, Any]]:
        """Compares a specific record's feature values against the training baseline."""
        explanations = []
        for feature in self.feature_names:
            val = float(record[feature])
            stats = self.feature_stats.get(feature, {})
            mean = stats.get("mean", 0.0)
            std = max(1e-5, stats.get("std", 1.0))
            median = stats.get("median", 0.0)

            # Z-score deviation from training population mean
            z_score = (val - mean) / std

            if abs(z_score) >= 1.5 or val > stats.get("p95", 0.0):
                explanations.append({
                    "feature": feature,
                    "current_value": val,
                    "training_mean": round(mean, 2),
                    "training_median": round(median, 2),
                    "std_deviation": round(z_score, 2),
                    "anomaly_signal": "HIGH" if abs(z_score) >= 3.0 else "ELEVATED",
                })

        # Sort by most deviant features first
        explanations.sort(key=lambda x: abs(x["std_deviation"]), reverse=True)
        return explanations
