"""Insider Threat Simulation Engine for Demonstration & Live Detection.

Generates synthetic behavioral telemetry events, aggregates them into the EXACT
20 production model features, executes inference via the existing Isolation Forest,
and optionally triggers alerts through the AlertService.
"""

import uuid
import logging
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

from app.services.detection_service import detection_service
from app.services.alert_service import alert_service
from app.db.repositories import (
    alert_repository,
    incident_brief_repository,
    case_repository,
    case_brief_repository,
)

logger = logging.getLogger("insider_threat.simulator_service")

# Exact 20 production feature names in order
PRODUCTION_FEATURE_NAMES = [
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

SCENARIO_METADATA = {
    "normal_employee": {
        "id": "normal_employee",
        "name": "Normal Employee",
        "description": "Standard business-hours activity with single workstation access, low email volume, no unusual USB usage, and standard web browsing.",
        "expected_behavior": "Demonstrate baseline-like behavioral pattern aligned with training population averages.",
        "category": "Baseline",
    },
    "after_hours_activity": {
        "id": "after_hours_activity",
        "name": "After-Hours Activity",
        "description": "Late-night workstation access, multiple nocturnal sessions, increased after-hours email traffic, and nighttime web queries.",
        "expected_behavior": "Evaluates detection response to abnormal temporal access patterns.",
        "category": "Temporal Anomaly",
    },
    "usb_data_copy": {
        "id": "usb_data_copy",
        "name": "USB / Data Copy",
        "description": "Removable storage connection events combined with unusually high file copying across multiple unique file extensions.",
        "expected_behavior": "Simulates potential data exfiltration via removable media.",
        "category": "Data Exfiltration",
    },
    "multi_action_risk": {
        "id": "multi_action_risk",
        "name": "Multi-Action Insider Risk",
        "description": "Compound high-risk pattern: weekend logins, multiple workstations, USB connections, bulk file copying, external emails with attachments, and late-night web browsing.",
        "expected_behavior": "Demonstrates multi-vector behavioral deviation triggering high or critical anomaly severity.",
        "category": "Compound Threat",
    },
}

# Alias mapping for flexibility
SCENARIO_ALIASES = {
    "abnormal_multi_action": "multi_action_risk",
    "scenario_1": "normal_employee",
    "scenario_2": "after_hours_activity",
    "scenario_3": "usb_data_copy",
    "scenario_4": "multi_action_risk",
}


class SimulatorService:
    """Service handling synthetic event generation and live demonstration."""

    def __init__(self):
        self.feature_names = PRODUCTION_FEATURE_NAMES

    def get_available_scenarios(self) -> List[Dict[str, Any]]:
        """Returns the list of supported simulation scenarios with descriptions."""
        return list(SCENARIO_METADATA.values())

    def _normalize_scenario_key(self, scenario_key: str) -> str:
        key = scenario_key.strip().lower()
        if key in SCENARIO_ALIASES:
            return SCENARIO_ALIASES[key]
        if key in SCENARIO_METADATA:
            return key
        return "normal_employee"

    def generate_scenario_events(
        self,
        scenario: str,
        user_id: str = "SIM_USER_001",
        base_date: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Generates synthetic behavioral telemetry events for the given scenario."""
        canonical_scenario = self._normalize_scenario_key(scenario)
        date_str = base_date or datetime.now(timezone.utc).strftime("%Y-%m-%d")

        events: List[Dict[str, Any]] = []

        if canonical_scenario == "normal_employee":
            # Normal working hours login at 09:02 on PC-01
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T09:02:15Z",
                "event_type": "LOGIN",
                "metadata": {"pc": "PC-1021", "after_hours": False, "weekend": False},
            })

            # Normal email traffic (8 emails, 2 external, 1 small attachment)
            for i, hour in enumerate([9, 10, 11, 13, 14, 15, 16, 17]):
                is_ext = i in (2, 5)
                has_att = i == 3
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T{hour:02d}:{10 + i * 5:02d}:00Z",
                    "event_type": "EMAIL",
                    "metadata": {
                        "is_external": is_ext,
                        "attachment_count": 1 if has_att else 0,
                        "size_bytes": 150_000 if has_att else 25_000,
                        "after_hours": False,
                    },
                })

            # Baseline web activity (75 requests across business domains)
            domains = [
                "jira.corp.internal", "confluence.corp.internal", "github.com",
                "google.com", "stackoverflow.com", "slack.com", "aws.amazon.com",
                "docs.python.org", "wikipedia.org", "nytimes.com", "linkedin.com",
            ]
            for i in range(75):
                dom = domains[i % len(domains)]
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T{9 + (i // 10):02d}:{(i * 7) % 60:02d}:00Z",
                    "event_type": "WEB_REQUEST",
                    "metadata": {"domain": dom, "after_hours": False},
                })

            # Single normal file copy
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T11:45:00Z",
                "event_type": "FILE_COPY",
                "metadata": {"filename": "Q3_Weekly_Status.docx", "file_type": ".docx", "size_bytes": 45000},
            })

        elif canonical_scenario == "after_hours_activity":
            # Standard login plus 3 late-night logins
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T09:15:00Z",
                "event_type": "LOGIN",
                "metadata": {"pc": "PC-1021", "after_hours": False, "weekend": False},
            })
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T22:30:10Z",
                "event_type": "LOGIN",
                "metadata": {"pc": "PC-1021", "after_hours": True, "weekend": False},
            })
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T01:15:22Z",
                "event_type": "LOGIN",
                "metadata": {"pc": "PC-1021", "after_hours": True, "weekend": False},
            })
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T03:40:05Z",
                "event_type": "LOGIN",
                "metadata": {"pc": "PC-1021", "after_hours": True, "weekend": False},
            })

            # Daytime emails + 12 nocturnal emails
            for i in range(5):
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T14:{i * 10:02d}:00Z",
                    "event_type": "EMAIL",
                    "metadata": {"is_external": False, "attachment_count": 0, "after_hours": False},
                })
            for i in range(12):
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T23:{i * 4:02d}:00Z",
                    "event_type": "EMAIL",
                    "metadata": {"is_external": i % 2 == 0, "attachment_count": 1 if i % 3 == 0 else 0, "after_hours": True},
                })

            # Significant nighttime web browsing (65 requests after hours)
            for i in range(65):
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T01:{i % 60:02d}:00Z",
                    "event_type": "WEB_REQUEST",
                    "metadata": {"domain": f"external-resource-{(i % 15)}.org", "after_hours": True},
                })

        elif canonical_scenario == "usb_data_copy":
            # Normal morning login
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T09:00:00Z",
                "event_type": "LOGIN",
                "metadata": {"pc": "PC-2045", "after_hours": False, "weekend": False},
            })

            # USB connect / disconnect events with multiple devices
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T11:15:00Z",
                "event_type": "USB_CONNECT",
                "metadata": {"device_id": "USB_SANDISK_ULTRA_64GB", "pc": "PC-2045"},
            })
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T12:05:00Z",
                "event_type": "USB_DISCONNECT",
                "metadata": {"device_id": "USB_SANDISK_ULTRA_64GB", "pc": "PC-2045"},
            })
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T14:10:00Z",
                "event_type": "USB_CONNECT",
                "metadata": {"device_id": "USB_KINGSTON_DT_128GB", "pc": "PC-2045"},
            })
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T15:45:00Z",
                "event_type": "USB_DISCONNECT",
                "metadata": {"device_id": "USB_KINGSTON_DT_128GB", "pc": "PC-2045"},
            })

            # Unusually high file copying: 35 unique files across 7 distinct file types
            file_extensions = [".docx", ".pdf", ".xlsx", ".zip", ".sql", ".py", ".csv"]
            for i in range(35):
                ext = file_extensions[i % len(file_extensions)]
                fname = f"internal_intel_doc_{i:03d}{ext}"
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T14:{15 + (i % 40):02d}:00Z",
                    "event_type": "FILE_COPY",
                    "metadata": {
                        "filename": fname,
                        "file_type": ext,
                        "size_bytes": 1024 * (500 + i * 50),
                    },
                })

            # Standard web and email volume
            for i in range(25):
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T10:{i:02d}:00Z",
                    "event_type": "WEB_REQUEST",
                    "metadata": {"domain": "corp.internal", "after_hours": False},
                })
            for i in range(6):
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T13:{i * 8:02d}:00Z",
                    "event_type": "EMAIL",
                    "metadata": {"is_external": False, "attachment_count": 0, "after_hours": False},
                })

        elif canonical_scenario == "multi_action_risk":
            # Weekend logins across 3 distinct computers at night
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T02:14:00Z",
                "event_type": "LOGIN",
                "metadata": {"pc": "PC-4411", "after_hours": True, "weekend": True},
            })
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T03:30:00Z",
                "event_type": "LOGIN",
                "metadata": {"pc": "PC-8802", "after_hours": True, "weekend": True},
            })
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T04:45:00Z",
                "event_type": "LOGIN",
                "metadata": {"pc": "PC-9999", "after_hours": True, "weekend": True},
            })

            # USB connection events
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T02:20:00Z",
                "event_type": "USB_CONNECT",
                "metadata": {"device_id": "USB_CORSAIR_SURVIVOR_128", "pc": "PC-4411"},
            })
            events.append({
                "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                "user_id": user_id,
                "timestamp": f"{date_str}T04:30:00Z",
                "event_type": "USB_DISCONNECT",
                "metadata": {"device_id": "USB_CORSAIR_SURVIVOR_128", "pc": "PC-4411"},
            })

            # High volume file copying: 45 files across 6 file types
            exts = [".zip", ".tar.gz", ".sql", ".pdf", ".docx", ".key"]
            for i in range(45):
                ext = exts[i % len(exts)]
                fname = f"confidential_archive_{i:02d}{ext}"
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T02:{25 + (i % 35):02d}:00Z",
                    "event_type": "FILE_COPY",
                    "metadata": {"filename": fname, "file_type": ext, "size_bytes": 5_000_000},
                })

            # 22 emails sent, 16 to external domains, 14 with attachments, 6 large (>10MB), all after hours / weekend
            for i in range(22):
                is_ext = i < 16
                has_att = i < 14
                is_large = i < 6
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T03:{10 + (i * 2):02d}:00Z",
                    "event_type": "EMAIL",
                    "metadata": {
                        "is_external": is_ext,
                        "attachment_count": 2 if has_att else 0,
                        "size_bytes": 15_000_000 if is_large else 100_000,
                        "after_hours": True,
                    },
                })

            # 70 after-hours web requests to external file hosts
            web_domains = ["mega.nz", "anonfiles.com", "temp-mail.org", "pastebin.com", "proton.me", "dropmefiles.com"]
            for i in range(70):
                events.append({
                    "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                    "user_id": user_id,
                    "timestamp": f"{date_str}T04:{i % 60:02d}:00Z",
                    "event_type": "WEB_REQUEST",
                    "metadata": {"domain": web_domains[i % len(web_domains)], "after_hours": True},
                })

        return events

    def aggregate_events_to_features(
        self,
        events: List[Dict[str, Any]],
    ) -> Dict[str, float]:
        """Converts raw synthetic event sequence into the EXACT 20 production model features.
        
        Strictly preserves the schema and ordering expected by the trained Isolation Forest.
        """
        login_count = 0
        login_computers = set()
        after_hours_logins = 0
        weekend_logins = 0

        usb_connects = 0
        usb_disconnects = 0
        usb_devices = set()

        files_copied = 0
        unique_files = set()
        unique_file_types = set()

        emails_sent = 0
        external_emails = 0
        total_attachments = 0
        emails_with_att = 0
        after_hours_emails = 0
        large_emails = 0

        web_requests = 0
        unique_domains = set()
        after_hours_web = 0

        for evt in events:
            etype = evt.get("event_type", "").upper()
            meta = evt.get("metadata", {})
            ts = evt.get("timestamp", "")

            # Infer hour from timestamp if available
            hour = 12
            if "T" in ts and ":" in ts:
                try:
                    time_part = ts.split("T")[1]
                    hour = int(time_part.split(":")[0])
                except Exception:
                    hour = 12

            is_after_hours = meta.get("after_hours", hour < 8 or hour >= 18)
            is_weekend = meta.get("weekend", False)

            if etype == "LOGIN":
                login_count += 1
                pc = meta.get("pc", "PC-DEFAULT")
                login_computers.add(pc)
                if is_after_hours:
                    after_hours_logins += 1
                if is_weekend:
                    weekend_logins += 1

            elif etype == "USB_CONNECT":
                usb_connects += 1
                dev = meta.get("device_id")
                if dev:
                    usb_devices.add(dev)

            elif etype == "USB_DISCONNECT":
                usb_disconnects += 1
                dev = meta.get("device_id")
                if dev:
                    usb_devices.add(dev)

            elif etype == "FILE_COPY":
                files_copied += 1
                fname = meta.get("filename", f"file_{files_copied}")
                unique_files.add(fname)
                ftype = meta.get("file_type")
                if not ftype and "." in fname:
                    ftype = "." + fname.rsplit(".", 1)[1].lower()
                if ftype:
                    unique_file_types.add(ftype)

            elif etype == "EMAIL":
                emails_sent += 1
                if meta.get("is_external", False):
                    external_emails += 1
                att_count = int(meta.get("attachment_count", 0))
                total_attachments += att_count
                if att_count > 0:
                    emails_with_att += 1
                if is_after_hours:
                    after_hours_emails += 1
                size = meta.get("size_bytes", 0)
                if size > 10_000_000 or meta.get("is_large", False):
                    large_emails += 1

            elif etype == "WEB_REQUEST":
                web_requests += 1
                dom = meta.get("domain")
                if dom:
                    unique_domains.add(dom)
                if is_after_hours:
                    after_hours_web += 1

        total_events_count = len(events)

        # Assemble into EXACT 20 features
        return {
            "login_count": float(login_count),
            "unique_login_computers": float(len(login_computers)),
            "after_hours_login_count": float(after_hours_logins),
            "weekend_login_count": float(weekend_logins),
            "usb_connect_count": float(usb_connects),
            "usb_disconnect_count": float(usb_disconnects),
            "unique_devices": float(len(usb_devices)),
            "files_copied": float(files_copied),
            "unique_files": float(len(unique_files)),
            "unique_file_types": float(len(unique_file_types)),
            "emails_sent": float(emails_sent),
            "external_email_count": float(external_emails),
            "total_attachment_count": float(total_attachments),
            "emails_with_attachments": float(emails_with_att),
            "after_hours_email_count": float(after_hours_emails),
            "large_email_count": float(large_emails),
            "web_request_count": float(web_requests),
            "unique_domains": float(len(unique_domains)),
            "after_hours_web_count": float(after_hours_web),
            "total_events": float(total_events_count),
        }

    async def run_simulation(
        self,
        scenario: str,
        user_id: str = "SIM_USER_001",
    ) -> Dict[str, Any]:
        """Runs single-shot scenario simulation through the real Isolation Forest."""
        canonical_scenario = self._normalize_scenario_key(scenario)
        scenario_info = SCENARIO_METADATA.get(canonical_scenario, {})
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

        # 1. Generate events
        events = self.generate_scenario_events(canonical_scenario, user_id=user_id, base_date=date_str)

        # 2. Convert to EXACT 20 features
        features = self.aggregate_events_to_features(events)

        # 3. Model Inference via existing DetectionService & InsiderThreatPredictor
        pred = detection_service.predict_user_day(
            user_id=user_id,
            date=date_str,
            features=features,
        )

        anomaly_score = pred["anomaly_score"]
        is_anomaly = pred["is_anomaly"]
        severity = pred["severity"]
        deviations = pred["deviations"]
        model_version = pred.get("model_version", "v1.0-primary-20feat")

        # 4. Optional Alert Creation through existing AlertService
        alert_id = None
        if is_anomaly:
            try:
                alert_doc = {
                    "user_id": user_id,
                    "date": date_str,
                    "anomaly_score": anomaly_score,
                    "severity": severity,
                    "is_anomaly": is_anomaly,
                    "features": features,
                    "behavioral_deviations": deviations,
                    "model_version": model_version,
                    "source": "SIMULATOR",
                    "is_simulated": True,
                    "user_type": "SIMULATED",
                    "scenario": canonical_scenario,
                    "status": "OPEN",
                }
                created_alert = await alert_service.create_alert(alert_doc)
                alert_id = created_alert.get("alert_id") or created_alert.get("_id")
                logger.info("Simulator created alert '%s' for %s (%s).", alert_id, user_id, canonical_scenario)
            except Exception as e:
                logger.warning("Failed to persist simulated alert to DB: %s", str(e))

        return {
            "simulation_id": f"SIM_{uuid.uuid4().hex[:10]}",
            "user_id": user_id,
            "scenario": canonical_scenario,
            "scenario_title": scenario_info.get("name", canonical_scenario),
            "features": features,
            "anomaly_score": anomaly_score,
            "is_anomaly": is_anomaly,
            "severity": severity,
            "deviations": deviations,
            "events": events,
            "alert_id": alert_id,
            "user_type": "SIMULATED",
            "is_simulated": True,
        }

    async def run_live_simulation(
        self,
        scenario: str = "multi_action_risk",
        user_id: str = "SIM_USER_001",
    ) -> Dict[str, Any]:
        """Runs progressive multi-step simulation demonstrating real-time behavioral deviation accumulation."""
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        simulation_id = f"LIVE_{uuid.uuid4().hex[:10]}"

        # Define 5 progressive steps
        step_definitions: List[Dict[str, Any]] = [
            {
                "step": 1,
                "title": "Normal Workstation Login",
                "description": "Employee logs in during standard working hours at primary workstation.",
                "events": [
                    {
                        "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                        "user_id": user_id,
                        "timestamp": f"{date_str}T09:00:00Z",
                        "event_type": "LOGIN",
                        "metadata": {"pc": "PC-1021", "after_hours": False, "weekend": False},
                    }
                ],
            },
            {
                "step": 2,
                "title": "Removable USB Connection",
                "description": "Unauthorized external storage device connected to endpoint.",
                "events": [
                    {
                        "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                        "user_id": user_id,
                        "timestamp": f"{date_str}T10:15:30Z",
                        "event_type": "USB_CONNECT",
                        "metadata": {"device_id": "USB_SANDISK_EXTREME_64", "pc": "PC-1021"},
                    }
                ],
            },
            {
                "step": 3,
                "title": "Bulk File Copying (20 Files)",
                "description": "Rapid sequential copying of 20 confidential documents across diverse formats.",
                "events": [
                    {
                        "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                        "user_id": user_id,
                        "timestamp": f"{date_str}T10:30:{i:02d}Z",
                        "event_type": "FILE_COPY",
                        "metadata": {
                            "filename": f"sensitive_dossier_{i:02d}.{ext}",
                            "file_type": f".{ext}",
                            "size_bytes": 1024 * 500,
                        },
                    }
                    for i, ext in enumerate((["docx", "pdf", "xlsx", "zip", "sql", "py"] * 4)[:20])
                ],
            },
            {
                "step": 4,
                "title": "External Emails with Attachments",
                "description": "8 outbound emails sent to personal external domains with file attachments.",
                "events": [
                    {
                        "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                        "user_id": user_id,
                        "timestamp": f"{date_str}T11:00:{i * 5:02d}Z",
                        "event_type": "EMAIL",
                        "metadata": {
                            "is_external": True,
                            "attachment_count": 2,
                            "size_bytes": 2_500_000,
                            "after_hours": False,
                        },
                    }
                    for i in range(8)
                ],
            },
            {
                "step": 5,
                "title": "After-Hours Activity Spike",
                "description": "Late-night reconnection, nocturnal web browsing to file transfer hosts, and additional file exfiltration.",
                "events": [
                    {
                        "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                        "user_id": user_id,
                        "timestamp": f"{date_str}T22:45:00Z",
                        "event_type": "LOGIN",
                        "metadata": {"pc": "PC-2045", "after_hours": True, "weekend": True},
                    },
                    {
                        "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                        "user_id": user_id,
                        "timestamp": f"{date_str}T23:10:00Z",
                        "event_type": "USB_DISCONNECT",
                        "metadata": {"device_id": "USB_SANDISK_EXTREME_64", "pc": "PC-2045"},
                    },
                ] + [
                    {
                        "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                        "user_id": user_id,
                        "timestamp": f"{date_str}T23:{i * 6:02d}:00Z",
                        "event_type": "EMAIL",
                        "metadata": {
                            "is_external": True,
                            "attachment_count": 2,
                            "size_bytes": 15_000_000,
                            "after_hours": True,
                        },
                    }
                    for i in range(4)
                ] + [
                    {
                        "event_id": f"EVT_{uuid.uuid4().hex[:8]}",
                        "user_id": user_id,
                        "timestamp": f"{date_str}T23:{15 + i:02d}:00Z",
                        "event_type": "WEB_REQUEST",
                        "metadata": {"domain": "mega.nz", "after_hours": True},
                    }
                    for i in range(30)
                ],
            },
        ]

        accumulated_events: List[Dict[str, Any]] = []
        steps_output = []
        latest_alert_id = None

        for step_def in step_definitions:
            events_to_add = step_def.get("events", [])
            if isinstance(events_to_add, list):
                accumulated_events.extend(events_to_add)
            features = self.aggregate_events_to_features(accumulated_events)

            pred = detection_service.predict_user_day(
                user_id=user_id,
                date=date_str,
                features=features,
            )

            score = pred["anomaly_score"]
            is_ano = pred["is_anomaly"]
            sev = pred["severity"]
            devs = pred["deviations"]
            model_ver = pred.get("model_version", "v1.0-primary-20feat")

            # Create or update alert on anomalous detection
            step_alert_id = None
            if is_ano:
                try:
                    alert_doc = {
                        "user_id": user_id,
                        "date": date_str,
                        "anomaly_score": score,
                        "severity": sev,
                        "is_anomaly": is_ano,
                        "features": features,
                        "behavioral_deviations": devs,
                        "model_version": model_ver,
                        "source": "SIMULATOR",
                        "is_simulated": True,
                        "user_type": "SIMULATED",
                        "scenario": "live_progressive_stream",
                        "status": "OPEN",
                    }
                    created = await alert_service.create_alert(alert_doc)
                    step_alert_id = created.get("alert_id") or created.get("_id")
                    latest_alert_id = step_alert_id
                except Exception as e:
                    logger.warning("Error creating live simulation alert: %s", str(e))

            steps_output.append({
                "step": step_def["step"],
                "title": step_def["title"],
                "description": step_def["description"],
                "new_events": step_def["events"],
                "total_events_so_far": len(accumulated_events),
                "aggregated_features": features,
                "anomaly_score": score,
                "is_anomaly": is_ano,
                "severity": sev,
                "deviations": devs,
                "alert_id": step_alert_id,
            })

        final_step = steps_output[-1]
        return {
            "simulation_id": simulation_id,
            "user_id": user_id,
            "scenario": "live_progressive_stream",
            "scenario_title": "Live Progressive Telemetry Stream",
            "steps": steps_output,
            "final_features": final_step["aggregated_features"],
            "final_anomaly_score": final_step["anomaly_score"],
            "final_is_anomaly": final_step["is_anomaly"],
            "final_severity": final_step["severity"],
            "final_alert_id": latest_alert_id,
            "user_type": "SIMULATED",
            "is_simulated": True,
        }

    async def reset_simulation(self) -> Dict[str, Any]:
        """Removes ONLY simulator-generated records (is_simulated: true, user_type: SIMULATED, or SIM_ prefix).
        
        Guarantees that production CERT records and real SOC alerts are never deleted.
        """
        deleted_alerts = 0
        deleted_briefs = 0
        deleted_cases = 0
        deleted_case_briefs = 0

        try:
            deleted_alerts = await alert_repository.delete_simulated_alerts()
            logger.info("Purged %d simulated alerts from database.", deleted_alerts)
        except Exception as e:
            logger.warning("Error deleting simulated alerts: %s", str(e))

        try:
            deleted_briefs = await incident_brief_repository.delete_simulated_briefs()
            logger.info("Purged %d simulated incident briefs from database.", deleted_briefs)
        except Exception as e:
            logger.warning("Error deleting simulated briefs: %s", str(e))

        try:
            deleted_cases = await case_repository.delete_simulated_cases()
            logger.info("Purged %d simulated cases from database.", deleted_cases)
        except Exception as e:
            logger.warning("Error deleting simulated cases: %s", str(e))

        try:
            deleted_case_briefs = await case_brief_repository.delete_simulated_case_briefs()
            logger.info("Purged %d simulated case investigation briefs from database.", deleted_case_briefs)
        except Exception as e:
            logger.warning("Error deleting simulated case briefs: %s", str(e))

        return {
            "success": True,
            "message": f"Successfully reset simulation data. Removed {deleted_alerts} simulated alerts, {deleted_briefs} incident briefs, and {deleted_cases} simulated cases.",
            "deleted_alerts_count": deleted_alerts,
            "deleted_briefs_count": deleted_briefs,
            "deleted_cases_count": deleted_cases,
            "deleted_case_briefs_count": deleted_case_briefs,
        }


simulator_service = SimulatorService()
