"""Machine Learning Service for Insider Threat Anomaly Detection.

Handles loading and running inference with scikit-learn Isolation Forest model.
"""

import os
import logging
from pathlib import Path
from typing import Dict, Any, Optional

from app.core.config import settings

logger = logging.getLogger("insider_threat.ml")

class MLService:
    def __init__(self):
        self.model = None
        self.model_path = settings.ISOLATION_FOREST_MODEL_PATH
        self.is_ready = False

    def load_model(self) -> bool:
        """Loads trained Isolation Forest model from disk if available."""
        if not self.model_path.exists():
            logger.info(
                "No trained Isolation Forest model found at %s. (Expected during Phase 1 setup)",
                self.model_path,
            )
            self.is_ready = False
            return False

        try:
            import joblib
            self.model = joblib.load(self.model_path)
            self.is_ready = True
            logger.info("Loaded Isolation Forest model from %s", self.model_path)
            return True
        except Exception as e:
            logger.error("Failed to load Isolation Forest model: %s", str(e))
            self.is_ready = False
            return False

    def predict_anomaly(self, features: Dict[str, float]) -> Dict[str, Any]:
        """Runs anomaly detection on extracted user behavioral features."""
        if not self.is_ready or self.model is None:
            return {
                "anomaly": False,
                "anomaly_score": 0.0,
                "threat_level": "UNKNOWN",
                "message": "Model not trained or loaded yet. Complete Phase 3 to train Isolation Forest."
            }

        # Inference logic will be implemented in Phase 3
        return {
            "anomaly": False,
            "anomaly_score": 0.0,
            "threat_level": "LOW",
            "message": "Model inference pipeline placeholder."
        }

ml_service = MLService()
