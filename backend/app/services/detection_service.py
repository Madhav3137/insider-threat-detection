"""Detection Service wrapping the Primary Isolation Forest Model.

Exposes standardized inference methods, score calibration, severity mapping,
and behavioral deviation extraction for single and batch predictions.
"""

import json
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional
import pandas as pd

from app.core.config import settings
from app.ml.predict import InsiderThreatPredictor

logger = logging.getLogger("insider_threat.detection_service")


class DetectionService:
    """Service wrapper around InsiderThreatPredictor for production inference."""

    def __init__(self):
        self.predictor: Optional[InsiderThreatPredictor] = None
        self.is_ready: bool = False
        self._load_predictor()

    def _load_predictor(self):
        """Loads trained Isolation Forest and metadata from disk."""
        model_path = settings.ISOLATION_FOREST_MODEL_PATH
        metadata_path = settings.MODEL_METADATA_PATH

        if not model_path.exists() or not metadata_path.exists():
            logger.warning(
                "Model files missing at %s or %s. Detection service offline.",
                model_path,
                metadata_path,
            )
            self.is_ready = False
            return

        try:
            self.predictor = InsiderThreatPredictor(
                model_path=model_path,
                metadata_path=metadata_path,
            )
            self.is_ready = True
            logger.info("DetectionService initialized with model %s.", self.predictor.metadata.get("model_name"))
        except Exception as e:
            logger.error("Failed to initialize InsiderThreatPredictor: %s", str(e))
            self.is_ready = False

    @staticmethod
    def calculate_severity(score: float) -> str:
        """Categorizes 0-100 anomaly severity score into standard SOC tiers."""
        if score >= 90.0:
            return "CRITICAL"
        if score >= 75.0:
            return "HIGH"
        if score >= 50.0:
            return "MEDIUM"
        return "LOW"

    def predict_user_day(
        self,
        user_id: str,
        date: str,
        features: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Runs inference for a single user-day behavioral record.
        
        Returns anomaly severity (0-100), binary classification, severity tier,
        and top behavioral deviations from training baseline.
        """
        if not self.is_ready or self.predictor is None:
            raise RuntimeError("Detection model is not ready or loaded.")

        # Ensure all required features are present (defaulting missing ones to 0.0)
        row_dict: Dict[str, Any] = {"user_id": user_id, "date": date}
        for col in self.predictor.feature_names:
            row_dict[col] = float(features.get(col, 0.0))

        df = pd.DataFrame([row_dict])
        scored_df = self.predictor.predict_dataframe(df)
        record = scored_df.iloc[0]

        anomaly_score = float(record["anomaly_score"])
        is_anomaly = bool(record["anomaly_flag"])
        severity = self.calculate_severity(anomaly_score)

        # Extract behavioral deviations
        deviations_raw = self.predictor.explain_record(df.iloc[0])
        formatted_deviations = []
        for dev in deviations_raw[:5]:
            formatted_deviations.append({
                "feature": dev["feature"],
                "value": dev["current_value"],
                "z_score": dev["std_deviation"],
                "baseline_mean": dev["training_mean"],
                "anomaly_signal": dev["anomaly_signal"],
            })

        return {
            "user_id": user_id,
            "date": date,
            "anomaly_score": round(anomaly_score, 2),
            "is_anomaly": is_anomaly,
            "severity": severity,
            "deviations": formatted_deviations,
            "model_version": self.predictor.metadata.get("model_name", "v1.0-primary-20feat"),
        }

    def get_model_info(self) -> Dict[str, Any]:
        """Returns comprehensive model metadata, hyperparameters, and feature list."""
        if not self.is_ready or self.predictor is None:
            return {
                "status": "unavailable",
                "message": "Model artifacts not loaded.",
            }

        meta = self.predictor.metadata
        split_info = meta.get("split_information", {})
        score_cal = dict(meta.get("score_calibration", {}))
        if "train_samples" in split_info and "train_sample_count" not in score_cal:
            score_cal["train_sample_count"] = split_info["train_samples"]

        return {
            "status": "active",
            "model_version": meta.get("model_name", "v1.0-primary-20feat"),
            "model_type": meta.get("model_type") or meta.get("model_class", "IsolationForest"),
            "n_features": len(self.predictor.feature_names),
            "feature_names": self.predictor.feature_names,
            "parameters": meta.get("model_parameters") or meta.get("hyperparameters", {}),
            "training_date_range": split_info.get("train_date_range") or meta.get("training_date_range", {}),
            "score_calibration": score_cal,
            "artifacts": {
                "model_path": str(settings.ISOLATION_FOREST_MODEL_PATH),
                "metadata_path": str(settings.MODEL_METADATA_PATH),
            },
        }


detection_service = DetectionService()
