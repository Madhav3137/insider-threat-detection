"""Safe Development Script to Import Demo Anomaly Alerts into MongoDB.

Imports the top anomaly records from reports/top_anomalies.csv.
Idempotent: Uses compound key (user_id, date, model_version) to prevent duplicates.
Does NOT import the raw 15GB CERT dataset.
"""

import os
import sys
import asyncio
import logging
from pathlib import Path
import pandas as pd

# Add backend directory to sys.path
SCRIPT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = SCRIPT_DIR.parent
ROOT_DIR = BACKEND_DIR.parent
sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings
from app.db.database import db_manager, sanitize_mongodb_uri
from app.db.repositories import alert_repository
from app.services.detection_service import detection_service

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("import_demo_alerts")

FEATURE_NAMES = [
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


async def import_top_anomalies():
    """Reads reports/top_anomalies.csv and loads records into MongoDB anomaly_alerts."""
    csv_path = ROOT_DIR / "reports" / "top_anomalies.csv"
    if not csv_path.exists():
        logger.error("Top anomalies report not found at %s. Complete Phase 4 evaluation first.", csv_path)
        return

    logger.info("Reading top anomalies from %s...", csv_path)
    df = pd.read_csv(csv_path)
    logger.info("Found %d candidate anomaly records.", len(df))

    # Connect to MongoDB
    connected = await db_manager.connect(settings.MONGODB_URI, settings.MONGODB_DATABASE)
    if not connected:
        logger.error(
            "Could not connect to MongoDB (%s). Please check if MongoDB is running.",
            sanitize_mongodb_uri(settings.MONGODB_URI),
        )
        return

    imported_count = 0
    updated_count = 0

    for idx, row in df.iterrows():
        user_id = str(row["user_id"]).strip()
        date = str(row["date"]).strip()
        anomaly_score = float(row["anomaly_score"])
        severity = detection_service.calculate_severity(anomaly_score)

        # Extract features dictionary
        features = {}
        for feat in FEATURE_NAMES:
            if feat in row:
                features[feat] = float(row[feat])

        # Parse behavioral deviations string or use detection_service
        deviations = []
        if detection_service.is_ready and detection_service.predictor:
            feat_series = pd.Series(features)
            raw_devs = detection_service.predictor.explain_record(feat_series)
            for d in raw_devs[:5]:
                deviations.append({
                    "feature": d["feature"],
                    "value": d["current_value"],
                    "z_score": d["std_deviation"],
                    "baseline_mean": d["training_mean"],
                    "anomaly_signal": d["anomaly_signal"],
                })

        alert_dict = {
            "user_id": user_id,
            "date": date,
            "anomaly_score": round(anomaly_score, 2),
            "severity": severity,
            "model_version": "v1.0-primary-20feat",
            "status": "OPEN",
            "features": features,
            "behavioral_deviations": deviations,
            "is_anomaly": True,
        }

        # Check existing
        existing = await alert_repository.get_alerts(user_id=user_id, start_date=date, end_date=date)
        if existing[1] > 0:
            updated_count += 1
        else:
            imported_count += 1

        await alert_repository.create_or_update_alert(alert_dict)

    logger.info(
        "Import completed successfully! Total processed: %d (New: %d, Updated: %d).",
        len(df),
        imported_count,
        updated_count,
    )

    # Show alert stats
    stats = await alert_repository.get_stats()
    logger.info(
        "Current MongoDB Alert Stats: Total: %d, High/Critical: %d, Medium: %d, Low: %d",
        stats["total_alerts"],
        stats["high_severity"],
        stats["medium_severity"],
        stats["low_severity"],
    )

    await db_manager.close()


if __name__ == "__main__":
    asyncio.run(import_top_anomalies())
