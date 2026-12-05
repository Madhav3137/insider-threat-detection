"""User Behavioral Analytics and Employee Risk Profile Service.

Provides longitudinal behavioral analytics across enterprise employee-days,
calculates 20-feature statistical baselines, derives transparent application-level
risk scores, and extracts feature deviations, trends, and timelines.
"""

import os
import math
import logging
from datetime import datetime, timezone, timedelta
from typing import Dict, Any, List, Optional, Tuple
from pathlib import Path
import pandas as pd
import numpy as np

from app.db.repositories import alert_repository, DatabaseNotAvailableException
from app.db.database import db_manager

logger = logging.getLogger("insider_threat.user_analytics")

# Exact 20 production feature schema
PRODUCTION_FEATURES = [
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

def _find_processed_csv() -> Path:
    candidates = [
        Path(__file__).resolve().parent.parent.parent.parent / "datasets" / "processed" / "user_day_features.csv",
        Path(__file__).resolve().parent.parent.parent / "datasets" / "processed" / "user_day_features.csv",
        Path.cwd() / "datasets" / "processed" / "user_day_features.csv",
    ]
    for c in candidates:
        if c.exists():
            return c
    return candidates[0]

PROCESSED_CSV_PATH = _find_processed_csv()


class UserAnalyticsService:
    """Service providing longitudinal behavioral profiling, risk scoring, and baselines."""

    def __init__(self, csv_path: Optional[Path] = None):
        self.csv_path = csv_path or PROCESSED_CSV_PATH
        self._user_features_cache: Dict[str, pd.DataFrame] = {}
        self._known_cert_users: Optional[List[str]] = None
        self._cache_max_size = 256

    def _get_known_cert_users(self) -> List[str]:
        """Discovers distinct CERT user IDs from processed CSV with one-time memoization."""
        if self._known_cert_users is not None:
            return self._known_cert_users

        if not self.csv_path.exists():
            self._known_cert_users = []
            return self._known_cert_users

        try:
            df = pd.read_csv(self.csv_path, usecols=["user_id"])
            distinct = sorted(df["user_id"].dropna().unique().tolist())
            self._known_cert_users = distinct
            logger.info("Indexed %d distinct CERT user accounts from feature repository.", len(distinct))
            return self._known_cert_users
        except Exception as e:
            logger.warning("Failed indexing CERT users from %s: %s", self.csv_path, e)
            self._known_cert_users = []
            return self._known_cert_users

    def _load_user_features(self, user_id: str) -> pd.DataFrame:
        """Loads all historical user-days for a user from CSV with in-memory caching."""
        if user_id in self._user_features_cache:
            return self._user_features_cache[user_id]

        if not self.csv_path.exists():
            return pd.DataFrame()

        chunks = []
        try:
            for chunk in pd.read_csv(self.csv_path, chunksize=50000):
                matched = chunk[chunk["user_id"] == user_id]
                if not matched.empty:
                    chunks.append(matched)

            if chunks:
                df = pd.concat(chunks, ignore_index=True)
                df = df.sort_values(by="date").reset_index(drop=True)
            else:
                df = pd.DataFrame()

            # Maintain LRU size bound
            if len(self._user_features_cache) >= self._cache_max_size:
                oldest_key = next(iter(self._user_features_cache))
                self._user_features_cache.pop(oldest_key, None)

            self._user_features_cache[user_id] = df
            return df
        except Exception as e:
            logger.warning("Error loading user-days for %s from CSV: %s", user_id, e)
            return pd.DataFrame()

    @staticmethod
    def _extract_deviation_z(item: Any) -> float:
        """Safely extracts a finite absolute z-score from a deviation or alert record."""
        if not isinstance(item, dict):
            return 0.0
        for key in ("z_score", "std_deviation"):
            raw_val = item.get(key)
            if raw_val is not None:
                try:
                    z = abs(float(raw_val))
                    if math.isfinite(z):
                        return z
                except (TypeError, ValueError):
                    pass
        if "1000%" in str(item.get("description", "")):
            return 5.0
        return 0.0

    @classmethod
    def compute_max_deviation_z(
        cls,
        alerts: Optional[List[Dict[str, Any]]] = None,
        deviations: Optional[List[Dict[str, Any]]] = None,
    ) -> float:
        """Evaluates the strongest valid deviation evidence across alerts and current observations."""
        max_z = 0.0
        if deviations:
            for d in deviations:
                z = cls._extract_deviation_z(d)
                if z > max_z:
                    max_z = z
        if alerts:
            for a in alerts:
                if not isinstance(a, dict):
                    continue
                for d in (a.get("behavioral_deviations") or []):
                    z = cls._extract_deviation_z(d)
                    if z > max_z:
                        max_z = z
        return max_z

    def calculate_risk_score(
        self,
        alerts: List[Dict[str, Any]],
        deviations: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[float, str, Dict[str, float]]:
        """Calculates transparent, bounded application-level behavioral risk score (0-100).
        
        Formula:
        Risk Score = Severity Component (35) + Recent Anomaly Component (25) +
                     Frequency & Persistence (25) + Deviation Magnitude (15).
        
        Tiers:
        0 - 24.9:   LOW
        25 - 49.9:  MEDIUM
        50 - 74.9:  HIGH
        75 - 100.0: CRITICAL
        """
        if not alerts:
            return 0.0, "LOW", {"severity": 0.0, "recency": 0.0, "frequency": 0.0, "deviation": 0.0}

        # 1. Severity Component (Max 35 points)
        num_crit = sum(1 for a in alerts if (a.get("severity") or "").upper() == "CRITICAL")
        num_high = sum(1 for a in alerts if (a.get("severity") or "").upper() == "HIGH")
        num_med = sum(1 for a in alerts if (a.get("severity") or "").upper() == "MEDIUM")

        if num_crit > 0:
            sev_comp = min(35.0, 25.0 + min(2, num_crit) * 5.0)
        elif num_high > 0:
            sev_comp = min(25.0, 15.0 + min(3, num_high) * 3.0)
        elif num_med > 0:
            sev_comp = min(15.0, 8.0 + min(3, num_med) * 2.0)
        elif alerts:
            sev_comp = 5.0
        else:
            sev_comp = 0.0

        # 2. Recent Anomaly Component (Max 25 points)
        # Uses latest alert's anomaly score (0-100)
        if alerts:
            sorted_alerts = sorted(alerts, key=lambda a: a.get("date", ""), reverse=True)
            latest_score = float(sorted_alerts[0].get("anomaly_score") or 0.0)
            recency_comp = min(25.0, (latest_score / 100.0) * 25.0)
        else:
            recency_comp = 0.0

        # 3. Frequency & Persistence Component (Max 25 points)
        # Recurring anomalies indicate chronic behavioral risk
        freq_comp = min(25.0, len(alerts) * 5.0)

        # 4. Deviation Magnitude Component (Max 15 points)
        # Evaluates the strongest valid statistical shift across alerts and current observations
        max_z = self.compute_max_deviation_z(alerts=alerts, deviations=deviations)

        if max_z > 0:
            dev_comp = min(15.0, max_z * 2.5)
        elif alerts:
            dev_comp = 5.0
        else:
            dev_comp = 0.0

        total = min(100.0, round(sev_comp + recency_comp + freq_comp + dev_comp, 1))

        if total >= 75.0:
            tier = "CRITICAL"
        elif total >= 50.0:
            tier = "HIGH"
        elif total >= 25.0:
            tier = "MEDIUM"
        else:
            tier = "LOW"

        components = {
            "severity": round(sev_comp, 1),
            "recency": round(recency_comp, 1),
            "frequency": round(freq_comp, 1),
            "deviation": round(dev_comp, 1),
        }

        return total, tier, components

    async def get_user_analytics_list(
        self,
        search: Optional[str] = None,
        risk_level: Optional[str] = None,
        source: Optional[str] = "CERT",
        sort_by: str = "risk_score",
        sort_order: str = "desc",
        page: int = 1,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Returns paginated, filterable user behavioral analytics list."""
        page = max(1, page)
        limit = max(1, min(limit, 100))
        source_filter = (source or "CERT").upper()

        user_metrics: Dict[str, Dict[str, Any]] = {}

        # 1. Aggregate from anomaly_alerts in MongoDB
        if db_manager.is_ready and db_manager.db is not None:
            pipeline: List[Dict[str, Any]] = [
                {
                    "$group": {
                        "_id": "$user_id",
                        "total_alerts": {"$sum": 1},
                        "critical_alerts": {
                            "$sum": {"$cond": [{"$eq": ["$severity", "CRITICAL"]}, 1, 0]}
                        },
                        "high_alerts": {
                            "$sum": {"$cond": [{"$eq": ["$severity", "HIGH"]}, 1, 0]}
                        },
                        "anomaly_count": {
                            "$sum": {"$cond": ["$is_anomaly", 1, 0]}
                        },
                        "max_score": {"$max": "$anomaly_score"},
                        "latest_date": {"$max": "$date"},
                        "is_simulated": {"$max": "$is_simulated"},
                        "sources": {"$addToSet": "$source"},
                    }
                }
            ]
            try:
                alert_agg = await db_manager.db["anomaly_alerts"].aggregate(pipeline).to_list(1000)
                for doc in alert_agg:
                    uid = doc["_id"]
                    is_sim = bool(doc.get("is_simulated") or "SIMULATOR" in doc.get("sources", []))
                    
                    # Fetch alert history consistently (newest first, up to 100) matching get_user_profile
                    user_alerts_cursor = db_manager.db["anomaly_alerts"].find({"user_id": uid}).sort("date", -1)
                    sample_alerts = await user_alerts_cursor.to_list(100)
                    # Only query feature deviations when alert deviations haven't already saturated the 15-pt cap
                    deviations = None
                    if sample_alerts and self.compute_max_deviation_z(alerts=sample_alerts) < 6.0:
                        dev_res = await self.get_user_feature_deviations(uid)
                        deviations = dev_res.get("deviations", [])
                    risk_score, r_level, _ = self.calculate_risk_score(sample_alerts, deviations)

                    if doc["critical_alerts"] > 0:
                        highest_sev = "CRITICAL"
                    elif doc["high_alerts"] > 0:
                        highest_sev = "HIGH"
                    elif any((a.get("severity") or "").upper() == "MEDIUM" for a in sample_alerts):
                        highest_sev = "MEDIUM"
                    else:
                        highest_sev = "LOW"

                    top_feats: List[str] = []
                    for a in sample_alerts:
                        for dev in (a.get("behavioral_deviations") or []):
                            fname = dev.get("feature")
                            if fname and fname not in top_feats:
                                top_feats.append(fname)
                            if len(top_feats) >= 3:
                                break
                        if len(top_feats) >= 3:
                            break

                    peak_score = round(float(doc.get("max_score") or 0.0), 2)

                    user_metrics[uid] = {
                        "user_id": uid,
                        "risk_score": risk_score,
                        "risk_level": r_level,
                        "total_alerts": doc["total_alerts"],
                        "critical_alerts": doc["critical_alerts"],
                        "high_alerts": doc["high_alerts"],
                        "anomaly_count": doc["anomaly_count"],
                        "latest_anomaly_date": doc["latest_date"],
                        "last_activity_date": doc["latest_date"],
                        "last_active_date": doc["latest_date"],
                        "is_simulated": is_sim,
                        "source": "SIMULATED" if is_sim else "CERT",
                        "peak_anomaly_score": peak_score,
                        "highest_severity": highest_sev,
                        "top_features": top_feats,
                    }
            except Exception as e:
                logger.warning("Failed querying alert aggregates: %s", e)

        # 2. Add known CERT users from baseline dataset if source includes CERT
        if source_filter in ("CERT", "ALL"):
            cert_users = sorted(list(self._get_known_cert_users()))
            for cu in cert_users:
                if cu not in user_metrics:
                    user_metrics[cu] = {
                        "user_id": cu,
                        "risk_score": 0.0,
                        "risk_level": "LOW",
                        "total_alerts": 0,
                        "critical_alerts": 0,
                        "high_alerts": 0,
                        "anomaly_count": 0,
                        "latest_anomaly_date": None,
                        "last_activity_date": None,
                        "last_active_date": None,
                        "is_simulated": False,
                        "source": "CERT",
                        "peak_anomaly_score": 0.0,
                        "highest_severity": "LOW",
                        "top_features": [],
                    }

        all_items = list(user_metrics.values())
        # Guarantee 100% deterministic tie-breaking across queries
        all_items.sort(key=lambda x: x["user_id"])

        # 3. Apply Filters
        if source_filter == "CERT":
            all_items = [u for u in all_items if not u["is_simulated"]]
        elif source_filter == "SIMULATED":
            all_items = [u for u in all_items if u["is_simulated"]]

        if search:
            q = search.strip().lower()
            all_items = [u for u in all_items if q in u["user_id"].lower()]

        if risk_level:
            req_level = risk_level.strip().upper()
            all_items = [u for u in all_items if u["risk_level"] == req_level]

        # 4. Sorting
        reverse_order = (sort_order.lower() == "desc")
        if sort_by == "risk_score":
            all_items.sort(key=lambda x: (x["risk_score"], x["total_alerts"]), reverse=reverse_order)
        elif sort_by == "peak_anomaly_score":
            all_items.sort(key=lambda x: (x.get("peak_anomaly_score", 0.0), x["risk_score"]), reverse=reverse_order)
        elif sort_by == "anomaly_count":
            all_items.sort(key=lambda x: x["anomaly_count"], reverse=reverse_order)
        elif sort_by in ("latest_anomaly", "last_active_date", "last_activity_date"):
            all_items.sort(key=lambda x: x["latest_anomaly_date"] or "", reverse=reverse_order)
        elif sort_by == "total_alerts":
            all_items.sort(key=lambda x: x["total_alerts"], reverse=reverse_order)
        elif sort_by == "user_id":
            all_items.sort(key=lambda x: x["user_id"], reverse=reverse_order)
        else:
            all_items.sort(key=lambda x: (x["risk_score"], x["total_alerts"]), reverse=True)

        # 5. Pagination
        total = len(all_items)
        start = (page - 1) * limit
        end = start + limit
        paginated = all_items[start:end]
        pages = math.ceil(total / limit) if total > 0 else 1

        return {
            "items": paginated,
            "total": total,
            "page": page,
            "limit": limit,
            "pages": pages,
        }

    async def get_user_alerts(
        self,
        user_id: str,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        source: Optional[str] = None,
        page: int = 1,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Retrieves paginated alerts for a specific user from MongoDB."""
        page = max(1, page)
        limit = max(1, min(limit, 100))

        if not db_manager.is_ready or db_manager.db is None:
            return {"items": [], "total": 0, "page": page, "limit": limit, "pages": 1}

        query: Dict[str, Any] = {"user_id": user_id}
        if severity:
            query["severity"] = severity.upper()
        if status:
            query["status"] = status.upper()
        if source:
            query["source"] = source.upper()

        collection = db_manager.db["anomaly_alerts"]
        total = await collection.count_documents(query)
        cursor = collection.find(query).sort("date", -1).skip((page - 1) * limit).limit(limit)
        items = await cursor.to_list(limit)
        for item in items:
            if "alert_id" not in item:
                item["alert_id"] = str(item.get("_id") or f"ALT-{item.get('user_id')}-{item.get('date')}")
            item.pop("_id", None)

        pages = math.ceil(total / limit) if total > 0 else 1
        return {
            "items": items,
            "total": total,
            "page": page,
            "limit": limit,
            "pages": pages,
        }

    async def get_user_profile(self, user_id: str) -> Dict[str, Any]:
        """Retrieves comprehensive user profile summary."""
        user_id = user_id.strip()

        # 1. Fetch user alerts from MongoDB
        user_alerts: List[Dict[str, Any]] = []
        if db_manager.is_ready and db_manager.db is not None:
            cursor = db_manager.db["anomaly_alerts"].find({"user_id": user_id}).sort("date", -1)
            user_alerts = await cursor.to_list(100)
            for a in user_alerts:
                a.pop("_id", None)

        # 2. Check if user exists in CSV features
        user_df = self._load_user_features(user_id)

        if not user_alerts and user_df.empty:
            # Check if user is known CERT user
            if user_id not in self._get_known_cert_users():
                raise ValueError(f"User '{user_id}' not found in telemetry records or alert database.")

        # Determine dates
        first_observed = None
        last_activity = None
        latest_anomaly = None
        latest_score = None
        peak_score = None

        if not user_df.empty:
            first_observed = str(user_df["date"].iloc[0])
            last_activity = str(user_df["date"].iloc[-1])

        if user_alerts:
            latest_alert = user_alerts[0]
            latest_anomaly = latest_alert.get("date")
            latest_score = latest_alert.get("anomaly_score")
            valid_scores = []
            for a in user_alerts:
                raw_score = a.get("anomaly_score")
                if raw_score is not None:
                    try:
                        val = float(raw_score)
                        if math.isfinite(val):
                            valid_scores.append(val)
                    except (TypeError, ValueError):
                        pass
            if valid_scores:
                peak_score = round(max(valid_scores), 2)
            if not last_activity or (latest_anomaly and latest_anomaly > last_activity):
                last_activity = latest_anomaly
            if not first_observed:
                first_observed = user_alerts[-1].get("date")

        # Risk score calculation
        deviations_res = await self.get_user_feature_deviations(user_id)
        deviations = deviations_res.get("deviations", [])

        risk_score, risk_level, components = self.calculate_risk_score(user_alerts, deviations)

        crit_count = sum(1 for a in user_alerts if a.get("severity") == "CRITICAL")
        high_count = sum(1 for a in user_alerts if a.get("severity") == "HIGH")
        anomaly_count = sum(1 for a in user_alerts if a.get("is_anomaly"))

        is_simulated = any(a.get("is_simulated") for a in user_alerts) or user_id.startswith("SIM_")

        # Top behavioral indicators from deviations and alerts
        top_indicators = []
        for dev in deviations[:5]:
            top_indicators.append({
                "indicator": dev["feature"].replace("_", " ").title(),
                "deviation": f"{dev['z_score']:+.1f}σ ({dev['direction']})",
                "signal": dev["signal"],
            })

        return {
            "user_id": user_id,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "total_alerts": len(user_alerts),
            "critical_alerts": crit_count,
            "high_alerts": high_count,
            "anomaly_count": anomaly_count,
            "first_observed": first_observed,
            "last_activity": last_activity,
            "latest_anomaly": latest_anomaly,
            "is_simulated": is_simulated,
            "peak_anomaly_score": peak_score,
            "latest_anomaly_score": latest_score,
            "risk_components": components,
            "top_behavioral_indicators": top_indicators,
        }

    async def get_user_baseline(self, user_id: str) -> Dict[str, Any]:
        """Calculates 20-feature statistical baseline distributions for a user."""
        user_df = self._load_user_features(user_id)
        alerts: List[Dict[str, Any]] = []

        if db_manager.is_ready and db_manager.db is not None:
            cursor = db_manager.db["anomaly_alerts"].find({"user_id": user_id}).sort("date", 1)
            alerts = await cursor.to_list(100)

        # Fallback to features in alerts if user not in static CSV
        if user_df.empty and alerts:
            rows = []
            for a in alerts:
                feat = a.get("features", {})
                if feat:
                    rows.append({"user_id": user_id, "date": a.get("date"), **feat})
            if rows:
                user_df = pd.DataFrame(rows)

        if user_df.empty:
            raise ValueError(f"No behavioral observation history found for user '{user_id}'.")

        n_obs = len(user_df)
        baselines = []

        for feat in PRODUCTION_FEATURES:
            if feat in user_df.columns:
                series = pd.to_numeric(user_df[feat], errors="coerce").fillna(0.0)
            else:
                series = pd.Series([0.0] * n_obs)

            mean_val = float(series.mean())
            median_val = float(series.median())
            std_val = float(series.std()) if n_obs > 1 else 0.0
            if math.isnan(std_val):
                std_val = 0.0

            min_val = float(series.min())
            max_val = float(series.max())
            recent_val = float(series.iloc[-1])

            # Calculate safe change description
            change_pct = None
            if mean_val > 0.001:
                pct = ((recent_val - mean_val) / mean_val) * 100.0
                change_pct = round(pct, 1)
                change_desc = f"{pct:+.1f}% vs baseline"
            elif recent_val > 0:
                change_desc = f"Baseline was 0.0; recent value = {recent_val:.1f}"
            else:
                change_pct = 0.0
                change_desc = "Aligned with baseline (0.0)"

            baselines.append({
                "feature": feat,
                "mean": round(mean_val, 2),
                "median": round(median_val, 2),
                "std": round(std_val, 2),
                "min": round(min_val, 2),
                "max": round(max_val, 2),
                "current_value": round(recent_val, 2),
                "change_pct": change_pct,
                "change_description": change_desc,
            })

        return {
            "user_id": user_id,
            "observations_count": n_obs,
            "baselines": baselines,
        }

    async def get_user_feature_deviations(self, user_id: str) -> Dict[str, Any]:
        """Calculates statistical z-scores and deviation signals against baseline."""
        try:
            baseline_res = await self.get_user_baseline(user_id)
        except ValueError:
            return {"user_id": user_id, "deviations": []}

        deviations = []
        for b in baseline_res.get("baselines", []):
            feat = b["feature"]
            current = b.get("current_value", 0.0)
            mean = b.get("mean", 0.0)
            std = b.get("std", 0.0)

            # Prevent division by zero
            denom = std if std > 0.001 else 1.0
            diff = current - mean
            z = diff / denom

            if abs(diff) < 0.01:
                direction = "NORMAL"
            elif diff > 0:
                direction = "ABOVE_BASELINE"
            else:
                direction = "BELOW_BASELINE"

            abs_z = abs(z)
            if abs_z >= 4.0:
                signal = "CRITICAL"
            elif abs_z >= 2.5:
                signal = "HIGH"
            elif abs_z >= 1.5:
                signal = "MEDIUM"
            else:
                signal = "LOW"

            deviations.append({
                "feature": feat,
                "current_value": current,
                "baseline_mean": mean,
                "baseline_std": std,
                "z_score": round(z, 2),
                "direction": direction,
                "signal": signal,
            })

        # Rank by absolute z-score descending
        deviations.sort(key=lambda d: abs(d["z_score"]), reverse=True)
        return {"user_id": user_id, "deviations": deviations}

    async def get_user_risk_trend(self, user_id: str, window: str = "all") -> Dict[str, Any]:
        """Produces longitudinal behavioral observation series for specified time window."""
        user_df = self._load_user_features(user_id)
        alerts_map: Dict[str, Dict[str, Any]] = {}

        if db_manager.is_ready and db_manager.db is not None:
            cursor = db_manager.db["anomaly_alerts"].find({"user_id": user_id})
            alerts = await cursor.to_list(100)
            for a in alerts:
                d = a.get("date")
                if d:
                    alerts_map[d] = a

        # Fallback to alerts if user_df is empty
        if user_df.empty and alerts_map:
            rows = []
            for d, a in alerts_map.items():
                feat = a.get("features", {})
                rows.append({"user_id": user_id, "date": d, **feat})
            user_df = pd.DataFrame(rows).sort_values(by="date")

        if user_df.empty:
            return {"user_id": user_id, "window": window, "trend": []}

        # Window bounds
        window_lower = window.strip().lower()
        if window_lower in ("7d", "30d", "90d", "180d"):
            days = int(window_lower.replace("d", ""))
            # Take last N observed user-days or date cutoff
            user_df = user_df.tail(days)

        trend_points = []
        for _, row in user_df.iterrows():
            d_str = str(row["date"])
            alert_for_day = alerts_map.get(d_str)

            anom_score = alert_for_day.get("anomaly_score") if alert_for_day else None
            alert_count = 1 if alert_for_day else 0

            # Calculate daily point risk representation
            if alert_for_day:
                r_score = float(alert_for_day.get("anomaly_score") or 0.0)
            else:
                after_hrs_val = float(row.get("after_hours_login_count") or 0.0)
                r_score = 10.0 if after_hrs_val > 0 else 0.0

            trend_points.append({
                "date": d_str,
                "anomaly_score": round(float(anom_score), 2) if anom_score is not None else None,
                "risk_score": round(r_score, 1),
                "alert_count": alert_count,
                "files_copied": float(row.get("files_copied", 0.0)),
                "external_email_count": float(row.get("external_email_count", 0.0)),
                "after_hours_login_count": float(row.get("after_hours_login_count", 0.0)),
                "web_request_count": float(row.get("web_request_count", 0.0)),
                "usb_connect_count": float(row.get("usb_connect_count", 0.0)),
                "total_events": float(row.get("total_events", 0.0)),
            })

        return {
            "user_id": user_id,
            "window": window,
            "trend": trend_points,
        }

    async def get_user_timeline(self, user_id: str) -> Dict[str, Any]:
        """Constructs chronological security timeline combining alerts and telemetry events."""
        events: List[Dict[str, Any]] = []

        # 1. Add alerts
        if db_manager.is_ready and db_manager.db is not None:
            cursor = db_manager.db["anomaly_alerts"].find({"user_id": user_id}).sort("date", -1)
            alerts = await cursor.to_list(50)
            for a in alerts:
                sev = a.get("severity", "LOW")
                score = a.get("anomaly_score")
                source = a.get("source", "CERT_INGESTION")
                is_sim = bool(a.get("is_simulated"))
                d = a.get("date", "")

                events.append({
                    "event_id": f"EVT-ALERT-{a.get('alert_id', d)}",
                    "timestamp": f"{d} 18:00:00" if len(d) == 10 else d,
                    "event_type": "ANOMALY_ALERT",
                    "severity": sev,
                    "anomaly_score": score,
                    "description": a.get("summary_reason") or f"{sev} severity outlier flagged by Isolation Forest (score: {score})",
                    "source": source,
                    "is_simulated": is_sim,
                    "details": {
                        "alert_id": a.get("alert_id"),
                        "status": a.get("status"),
                        "deviations": (a.get("behavioral_deviations") or [])[:3],
                    },
                })

        # 2. Add behavioral milestones from features
        user_df = self._load_user_features(user_id)
        if not user_df.empty:
            # Look for notable days (USB connects or large file copying)
            for _, row in user_df.tail(30).iterrows():
                d = str(row["date"])
                usb_count = int(float(row.get("usb_connect_count") or 0))
                if usb_count > 0:
                    events.append({
                        "event_id": f"EVT-USB-{d}",
                        "timestamp": f"{d} 14:30:00",
                        "event_type": "USB_ACTIVITY",
                        "severity": "MEDIUM" if usb_count > 5 else "LOW",
                        "anomaly_score": None,
                        "description": f"Removable storage connected ({usb_count} connection events)",
                        "source": "CERT_INGESTION",
                        "is_simulated": False,
                    })

                after_hrs_count = int(float(row.get("after_hours_login_count") or 0))
                if after_hrs_count > 0:
                    events.append({
                        "event_id": f"EVT-AFTERHOURS-{d}",
                        "timestamp": f"{d} 22:15:00",
                        "event_type": "AFTER_HOURS_ACCESS",
                        "severity": "MEDIUM",
                        "anomaly_score": None,
                        "description": f"After-hours system access ({after_hrs_count} nocturnal sessions)",
                        "source": "CERT_INGESTION",
                        "is_simulated": False,
                    })

        # Sort newest first
        events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)

        return {
            "user_id": user_id,
            "total_events": len(events),
            "events": events[:50],
        }


user_analytics_service = UserAnalyticsService()
