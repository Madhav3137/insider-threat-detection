"""Pydantic schemas for request validation, query parameters, and API responses."""

from datetime import datetime, timezone
from typing import Dict, List, Optional, Any, Union
from pydantic import BaseModel, Field


# -----------------------------------------------------------------------------
# Authentication & User Management Schemas
# -----------------------------------------------------------------------------

class UserRegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, max_length=100, description="Full name of analyst")
    email: str = Field(..., min_length=5, max_length=150, description="Corporate email address")
    password: str = Field(..., min_length=8, max_length=128, description="Password (min 8 chars)")


class UserLoginRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=150)
    password: str = Field(..., min_length=1)


class UserResponse(BaseModel):
    user_id: str
    name: str
    email: str
    role: str = Field(..., description="ADMIN, ANALYST, or VIEWER")
    is_active: bool
    email_verified: bool = True
    created_at: Optional[Any] = None


class TokenResponse(BaseModel):
    access_token: Optional[str] = None
    token_type: str = "bearer"
    user: UserResponse
    verification_required: bool = False
    message: Optional[str] = None
    expires_in_seconds: Optional[int] = None
    resend_cooldown_seconds: Optional[int] = None


class VerifyEmailRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=150)
    otp: str = Field(..., pattern=r"^\d{6}$", description="6-digit numeric verification code")


class ResendOtpRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=150)


class ResendOtpResponse(BaseModel):
    success: bool = True
    message: str
    expires_in_seconds: int
    resend_cooldown_seconds: int


class DeleteAccountRequest(BaseModel):
    password: str = Field(..., min_length=1, description="Current password confirmation")
    confirmation: str = Field(..., min_length=1, description="Explicit confirmation phrase ('DELETE')")
    target_user_id: Optional[str] = Field(None, description="Must never target another user")
    user_id: Optional[str] = Field(None, description="Must never target another user")


class DeleteAccountResponse(BaseModel):
    success: bool = True
    message: str
    preserved_records: Dict[str, Any] = Field(default_factory=dict)


class UserRoleUpdate(BaseModel):
    role: str = Field(..., pattern="^(ADMIN|ANALYST|VIEWER)$", description="Role to assign: ADMIN, ANALYST, or VIEWER")


class UserStatusUpdate(BaseModel):
    is_active: bool = Field(..., description="Active account flag")


# -----------------------------------------------------------------------------
# System & Health Schemas
# -----------------------------------------------------------------------------

class HealthResponse(BaseModel):
    status: str = Field(default="healthy", description="System operational status")
    ml_model: bool = Field(default=False, description="Isolation Forest model readiness")
    mongodb: bool = Field(default=False, description="MongoDB database connectivity status")
    gemini: bool = Field(default=False, description="Gemini AI API key configured")
    gemini_configured: bool = Field(default=False, description="Alias for backward compatibility")
    ai_provider: str = Field(default="Google Gemini", description="Configured external AI provider")
    ai_model: Optional[str] = Field(default=None, description="Configured Gemini model identifier")
    ai_status: str = Field(default="fallback", description="AI service availability status ('configured' or 'fallback')")
    ai_fallback_active: bool = Field(default=False, description="True only when service is unconfigured or last call used local fallback")
    version: str = Field(..., description="Application version")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class HealthCheckResponse(BaseModel):
    status: str = Field(default="healthy", description="System operational status")
    version: str = Field(..., description="Application version")
    database_connected: bool = Field(default=False)
    models_ready: bool = Field(default=False)
    gemini_configured: bool = Field(default=False)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ThreatAlertSchema(BaseModel):
    alert_id: str
    user_id: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    anomaly_flag: bool = True
    ai_explanation: Optional[str] = None
    status: str = Field(default="OPEN")


class UserBehaviorSummary(BaseModel):
    user_id: str = Field(..., description="User / employee identifier (e.g. ACM2278)")
    logon_count: int = Field(default=0)
    after_hours_activity_count: int = Field(default=0)
    usb_file_transfer_count: int = Field(default=0)
    emails_to_external_count: int = Field(default=0)
    suspicious_url_visits: int = Field(default=0)


class ModelInferenceRequest(BaseModel):
    user_id: str
    features: Dict[str, float] = Field(..., description="Engineered behavioral feature dictionary")


class ModelInferenceResponse(BaseModel):
    user_id: str
    anomaly: bool
    anomaly_score: float
    threat_level: str
    message: str


# -----------------------------------------------------------------------------
# Model Telemetry & Inference Schemas
# -----------------------------------------------------------------------------

class ModelInfoResponse(BaseModel):
    status: str = Field(..., description="Active or unavailable")
    model_version: str = Field(..., description="Model identifier")
    model_type: str = Field(default="IsolationForest", description="Algorithm name")
    n_features: int = Field(..., description="Number of primary behavioral features")
    feature_names: List[str] = Field(..., description="Ordered list of primary feature names")
    parameters: Dict[str, Any] = Field(default_factory=dict, description="Isolation Forest hyperparameters")
    training_date_range: Dict[str, Any] = Field(default_factory=dict, description="Dataset training temporal bounds")
    score_calibration: Dict[str, Any] = Field(default_factory=dict, description="Normalization bounds for 0-100 severity index")
    artifacts: Dict[str, str] = Field(default_factory=dict, description="Paths to model artifacts")


class DetectionPredictRequest(BaseModel):
    user_id: str = Field(..., description="User / employee identifier (e.g. ACM2278)")
    date: str = Field(..., description="Observation date (YYYY-MM-DD)")
    features: Dict[str, float] = Field(..., description="Engineered behavioral feature dictionary")


class BehavioralDeviation(BaseModel):
    feature: str
    value: float
    z_score: float
    baseline_mean: Optional[float] = None
    anomaly_signal: Optional[str] = "ELEVATED"


class DetectionPredictResponse(BaseModel):
    user_id: str
    date: str
    anomaly_score: float = Field(..., ge=0.0, le=100.0, description="Normalized severity index (0-100)")
    is_anomaly: bool = Field(..., description="True if detected as an outlier by Isolation Forest")
    severity: str = Field(..., description="CRITICAL, HIGH, MEDIUM, or LOW")
    deviations: List[BehavioralDeviation] = Field(default_factory=list, description="Top deviating metrics")
    model_version: str = Field(default="v1.0-primary-20feat")


# -----------------------------------------------------------------------------
# Anomaly Alert Schemas
# -----------------------------------------------------------------------------

class AlertSchema(BaseModel):
    alert_id: str = Field(..., description="Unique alert identifier")
    user_id: str = Field(..., description="Employee identifier")
    date: str = Field(..., description="Observation date (YYYY-MM-DD)")
    anomaly_score: float = Field(..., description="Severity score 0-100")
    severity: str = Field(..., description="CRITICAL, HIGH, MEDIUM, or LOW")
    is_anomaly: Optional[bool] = Field(
        default=True,
        description="True when flagged as an outlier by Isolation Forest; False for elevated informational observation",
    )
    alert_type: Optional[str] = Field(
        default=None,
        description="ANOMALY_ALERT or INFORMATIONAL_OBSERVATION",
    )
    model_version: str = Field(default="v1.0-primary-20feat")
    status: str = Field(default="OPEN", description="OPEN, INVESTIGATING, RESOLVED, or FALSE_POSITIVE")
    features: Dict[str, Any] = Field(default_factory=dict, description="Daily behavioral event counts")
    behavioral_deviations: List[Dict[str, Any]] = Field(default_factory=list, description="Top statistical deviations")
    is_simulated: Optional[bool] = Field(default=False, description="Flag indicating synthetic demonstration record")
    source: Optional[str] = Field(default=None, description="Source of the alert: 'CERT_INGESTION' or 'SIMULATOR'")
    user_type: Optional[str] = Field(default=None, description="'SIMULATED' or 'CERT'")
    scenario: Optional[str] = Field(default=None, description="Simulation scenario identifier")
    created_at: Optional[Any] = None
    updated_at: Optional[Any] = None
    incident_brief: Optional[Dict[str, Any]] = Field(None, description="Cached AI incident brief if generated")


class AlertListResponse(BaseModel):
    items: List[AlertSchema] = Field(default_factory=list, description="List of alert records")
    total: int = Field(..., description="Total matching alerts count")
    page: int = Field(..., description="Current page number")
    limit: int = Field(..., description="Number of alerts per page")
    pages: int = Field(..., description="Total available pages")


class AlertStatusUpdate(BaseModel):
    status: str = Field(
        ...,
        pattern="^(OPEN|INVESTIGATING|RESOLVED|FALSE_POSITIVE)$",
        description="New investigation status: OPEN, INVESTIGATING, RESOLVED, or FALSE_POSITIVE",
    )


class AlertTimelinePoint(BaseModel):
    date: str
    count: int


class AlertStatsResponse(BaseModel):
    total_alerts: int
    anomaly_alerts: int = 0
    informational_observations: int = 0
    open_alerts: int
    investigating_alerts: int
    resolved_alerts: int
    false_positives: int
    high_severity: int
    medium_severity: int
    low_severity: int
    alerts_by_date: List[AlertTimelinePoint] = Field(default_factory=list)


# -----------------------------------------------------------------------------
# AI Incident Brief & Reasoning Schemas
# -----------------------------------------------------------------------------

class IncidentBriefSchema(BaseModel):
    incident_summary: str = Field(..., description="High-level factual summary of the anomalous behavior")
    risk_explanation: str = Field(..., description="Technical explanation of operational and data security risks")
    key_indicators: List[str] = Field(..., description="Bullet points of the primary behavioral deviations")
    behavioral_story: str = Field(..., description="Chronological narrative of observed actions")
    possible_risk_categories: List[str] = Field(..., description="Applicable risk tags")
    recommended_investigation_steps: List[str] = Field(..., description="Actionable investigative steps for a SOC analyst")
    confidence: str = Field(..., description="Analyst confidence level: 'low', 'medium', or 'high'")
    disclaimer: str = Field(
        default="This is an AI-generated investigation aid and does not establish malicious intent.",
        description="Mandatory non-accusatory advisory disclaimer",
    )


class ExplainRequest(BaseModel):
    user_id: str = Field(..., description="User identifier")
    date: str = Field(..., description="Observation date (YYYY-MM-DD)")
    anomaly_score: float = Field(..., ge=0.0, le=100.0, description="Isolation Forest anomaly severity score (0-100)")
    features: Dict[str, Any] = Field(default_factory=dict, description="Observed numerical feature counts")
    deviations: List[Dict[str, Any]] = Field(default_factory=list, description="Top statistical deviations vs population baseline")
    model_version: Optional[str] = Field("v1.0-primary-20feat", description="Model version string")


class ExplainResponse(BaseModel):
    success: bool = True
    source: str = Field(..., description="'gemini', 'fallback', or 'cached'")
    incident_brief: IncidentBriefSchema
    error: Optional[str] = None


# -----------------------------------------------------------------------------
# Insider Threat Simulator Schemas
# -----------------------------------------------------------------------------

class SimulationEvent(BaseModel):
    event_id: str = Field(..., description="Unique event ID")
    user_id: str = Field(..., description="Simulated user ID")
    timestamp: str = Field(..., description="Event timestamp (ISO 8601 or HH:MM)")
    event_type: str = Field(..., description="LOGIN, USB_CONNECT, USB_DISCONNECT, FILE_COPY, EMAIL, WEB_REQUEST")
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Contextual event metadata")


class SimulationRunRequest(BaseModel):
    scenario: str = Field(..., description="Scenario key: normal_employee, after_hours_activity, usb_data_copy, or multi_action_risk")
    user_id: str = Field(default="SIM_USER_001", description="Synthetic user identifier (e.g. SIM_USER_001)")


class SimulationRunResponse(BaseModel):
    simulation_id: str = Field(..., description="Unique run identifier")
    user_id: str = Field(..., description="Simulated user identity")
    scenario: str = Field(..., description="Executed scenario key")
    scenario_title: str = Field(..., description="Human-readable scenario title")
    features: Dict[str, float] = Field(..., description="Exact 20 production features")
    anomaly_score: float = Field(..., ge=0.0, le=100.0, description="Real Isolation Forest anomaly score")
    is_anomaly: bool = Field(..., description="True if Isolation Forest classified record as outlier")
    severity: str = Field(..., description="CRITICAL, HIGH, MEDIUM, or LOW")
    deviations: List[Dict[str, Any]] = Field(default_factory=list, description="Top statistical deviations from baseline")
    events: List[SimulationEvent] = Field(default_factory=list, description="Sequence of generated synthetic events")
    alert_id: Optional[str] = Field(None, description="Created anomaly alert ID if model flagged record")
    user_type: str = "SIMULATED"
    is_simulated: bool = True


class SimulationLiveStep(BaseModel):
    step: int = Field(..., description="1-indexed step number")
    title: str = Field(..., description="Step title")
    description: str = Field(..., description="Step activity description")
    new_events: List[SimulationEvent] = Field(default_factory=list, description="Events injected in this step")
    total_events_so_far: int = Field(..., description="Total event count up to this step")
    aggregated_features: Dict[str, float] = Field(..., description="Aggregated 20 features up to this step")
    anomaly_score: float = Field(..., description="Model anomaly score at this step")
    is_anomaly: bool = Field(..., description="Model classification at this step")
    severity: str = Field(..., description="Model severity at this step")
    deviations: List[Dict[str, Any]] = Field(default_factory=list, description="Deviations at this step")
    alert_id: Optional[str] = Field(None, description="Created or updated alert ID")


class SimulationLiveResponse(BaseModel):
    simulation_id: str = Field(..., description="Unique simulation run ID")
    user_id: str = Field(..., description="Simulated user identity")
    scenario: str = Field(..., description="Executed scenario")
    scenario_title: str = Field(..., description="Human-readable scenario title")
    steps: List[SimulationLiveStep] = Field(..., description="Progression of simulation steps")
    final_features: Dict[str, float] = Field(..., description="Final 20 aggregated features")
    final_anomaly_score: float = Field(..., description="Final anomaly score")
    final_is_anomaly: bool = Field(..., description="Final anomaly flag")
    final_severity: str = Field(..., description="Final severity")
    final_alert_id: Optional[str] = Field(None, description="Final alert ID if flagged")
    user_type: str = "SIMULATED"
    is_simulated: bool = True


class SimulationResetResponse(BaseModel):
    success: bool = True
    message: str
    deleted_alerts_count: int
    deleted_briefs_count: int
    deleted_cases_count: Optional[int] = 0
    deleted_case_briefs_count: Optional[int] = 0


class SimulationScenarioInfo(BaseModel):
    id: str
    name: str
    description: str
    expected_behavior: str
    category: str


# -----------------------------------------------------------------------------
# CERT Data Ingestion & Batch Threat Detection Schemas
# -----------------------------------------------------------------------------

class IngestionJobSchema(BaseModel):
    ingestion_id: str = Field(..., description="Unique ingestion job identifier")
    filename: str = Field(..., description="Sanitized uploaded filename")
    file_type: str = Field(..., description="CERT log type: logon, device, file, email, http")
    file_size: int = Field(..., description="File size in bytes")
    rows_processed: int = Field(default=0, description="Total CSV data records processed")
    users_discovered: int = Field(default=0, description="Number of distinct user accounts identified")
    date_range: Dict[str, Optional[str]] = Field(
        default_factory=lambda: {"start": None, "end": None},
        description="Temporal bounds of observed telemetry",
    )
    status: str = Field(default="QUEUED", description="QUEUED, PROCESSING, COMPLETED, or FAILED")
    created_at: Optional[Any] = None
    started_at: Optional[Any] = None
    completed_at: Optional[Any] = None
    error: Optional[str] = None


class IngestionUploadResponse(BaseModel):
    success: bool = True
    message: str
    job: IngestionJobSchema


class IngestionJobListResponse(BaseModel):
    jobs: List[IngestionJobSchema] = Field(default_factory=list)
    total: int


class DetectionJobSchema(BaseModel):
    detection_id: str = Field(..., description="Unique detection job identifier")
    ingestion_id: str = Field(..., description="Associated ingestion job identifier")
    status: str = Field(default="QUEUED", description="QUEUED, PROCESSING, COMPLETED, or FAILED")
    records_processed: int = Field(default=0, description="Raw telemetry records processed")
    observations_processed: int = Field(default=0, description="Aggregated user-day observations evaluated")
    users_processed: int = Field(default=0, description="Distinct users analyzed")
    anomalies_detected: int = Field(default=0, description="Outliers identified by Isolation Forest")
    anomaly_alerts_created: int = Field(default=0, description="Confirmed anomaly alerts persisted (is_anomaly=True)")
    informational_alerts_created: int = Field(default=0, description="Elevated sub-threshold observations persisted (is_anomaly=False)")
    start_time: Optional[Any] = None
    completion_time: Optional[Any] = None
    error: Optional[str] = None


class DetectionJobResponse(BaseModel):
    success: bool = True
    message: str
    job: DetectionJobSchema
    alerts_created: int = 0
    anomaly_alerts_created: int = 0
    informational_alerts_created: int = 0


# -----------------------------------------------------------------------------
# Phase 12: User Behavioral Analytics & Risk Profile Schemas
# -----------------------------------------------------------------------------

class UserAnalyticsItem(BaseModel):
    user_id: str
    risk_score: float = Field(..., ge=0.0, le=100.0, description="Application-level behavioral risk score (0-100)")
    risk_level: str = Field(..., description="LOW, MEDIUM, HIGH, or CRITICAL")
    total_alerts: int = 0
    critical_alerts: int = 0
    high_alerts: int = 0
    anomaly_count: int = 0
    latest_anomaly_date: Optional[str] = None
    last_activity_date: Optional[str] = None
    last_active_date: Optional[str] = None
    is_simulated: bool = False
    source: str = "CERT"
    peak_anomaly_score: float = 0.0
    highest_severity: str = "LOW"
    top_features: List[str] = Field(default_factory=list)


class UserAnalyticsListResponse(BaseModel):
    items: List[UserAnalyticsItem] = Field(default_factory=list)
    total: int
    page: int
    limit: int
    pages: int


class UserProfileSummary(BaseModel):
    user_id: str
    risk_score: float = Field(..., ge=0.0, le=100.0)
    risk_level: str
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    anomaly_count: int
    first_observed: Optional[str] = None
    last_activity: Optional[str] = None
    latest_anomaly: Optional[str] = None
    is_simulated: bool = False
    peak_anomaly_score: Optional[float] = None
    latest_anomaly_score: Optional[float] = None
    risk_components: Optional[Dict[str, float]] = None
    top_behavioral_indicators: List[Dict[str, Any]] = Field(default_factory=list)


class FeatureBaselineItem(BaseModel):
    feature: str
    mean: float
    median: float
    std: float
    min: float
    max: float
    current_value: Optional[float] = None
    change_pct: Optional[float] = None
    change_description: Optional[str] = None


class UserBaselineResponse(BaseModel):
    user_id: str
    observations_count: int
    baselines: List[FeatureBaselineItem] = Field(default_factory=list)


class FeatureDeviationItem(BaseModel):
    feature: str
    current_value: float
    baseline_mean: float
    baseline_std: float
    z_score: float
    direction: str = Field(..., description="ABOVE_BASELINE, BELOW_BASELINE, or NORMAL")
    signal: str = Field(..., description="CRITICAL, HIGH, MEDIUM, or LOW")


class UserFeatureDeviationsResponse(BaseModel):
    user_id: str
    deviations: List[FeatureDeviationItem] = Field(default_factory=list)


class RiskTrendPoint(BaseModel):
    date: str
    anomaly_score: Optional[float] = None
    risk_score: Optional[float] = None
    alert_count: int = 0
    files_copied: float = 0.0
    external_email_count: float = 0.0
    after_hours_login_count: float = 0.0
    web_request_count: float = 0.0
    usb_connect_count: float = 0.0
    total_events: float = 0.0


class UserRiskTrendResponse(BaseModel):
    user_id: str
    window: str
    trend: List[RiskTrendPoint] = Field(default_factory=list)


class UserTimelineEvent(BaseModel):
    event_id: str
    timestamp: str
    event_type: str
    severity: Optional[str] = None
    anomaly_score: Optional[float] = None
    description: str
    source: str
    is_simulated: bool = False
    details: Optional[Dict[str, Any]] = None


class UserTimelineResponse(BaseModel):
    user_id: str
    total_events: int
    events: List[UserTimelineEvent] = Field(default_factory=list)


# -----------------------------------------------------------------------------
# Phase 13: Case & Incident Management Foundation Schemas
# -----------------------------------------------------------------------------

class CaseUserRef(BaseModel):
    user_id: str = Field(..., description="User ID or sub")
    email: str = Field(..., description="Workstation email")
    name: str = Field(..., description="Full operator or analyst name")
    role: Optional[str] = Field(None, description="Analyst role")


class CaseNote(BaseModel):
    note_id: str = Field(..., description="Unique note ID (UUID)")
    text: str = Field(..., min_length=1, max_length=5000, description="Analyst observation text")
    author: CaseUserRef
    created_at: str = Field(..., description="ISO 8601 timestamp")


class CaseTimelineEvent(BaseModel):
    event_id: str = Field(..., description="Unique timeline event ID")
    event_type: str = Field(
        ...,
        description="CASE_CREATED | STATUS_CHANGE | ASSIGNMENT | NOTE_ADDED | ALERT_LINKED | ALERT_UNLINKED | RESOLUTION | CASE_CLOSED | CASE_REOPENED",
    )
    action: Optional[str] = Field(None, description="Action alias for event_type")
    timestamp: str = Field(..., description="ISO 8601 timestamp")
    performed_by: CaseUserRef
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Event-specific context and changes")

    def __init__(self, **data):
        if "event_type" in data and "action" not in data:
            data["action"] = data["event_type"]
        elif "action" in data and "event_type" not in data:
            data["event_type"] = data["action"]
        super().__init__(**data)


class CaseResolution(BaseModel):
    resolution_type: str = Field(
        ...,
        description="BENIGN | FALSE_POSITIVE | CONFIRMED_INCIDENT | ACCOUNT_COMPROMISE | POLICY_VIOLATION | UNDETERMINED",
    )
    summary: str = Field(..., min_length=1, max_length=2000, description="Analyst closing summary and findings")
    resolved_by: CaseUserRef
    resolved_at: str = Field(..., description="ISO 8601 timestamp")
    notes: Optional[str] = Field(None, description="Optional additional resolution notes")


class CaseCreateRequest(BaseModel):
    title: str = Field(..., min_length=3, max_length=200, description="Case title")
    description: str = Field(default="", max_length=5000, description="Detailed case background")
    severity: str = Field("MEDIUM", description="LOW | MEDIUM | HIGH | CRITICAL")
    priority: str = Field("MEDIUM", description="LOW | MEDIUM | HIGH | CRITICAL")
    related_alert_ids: List[str] = Field(default_factory=list, description="List of alert IDs to link")
    affected_user_ids: List[str] = Field(default_factory=list, description="Target monitored user IDs")
    tags: List[str] = Field(default_factory=list, description="Investigation categorization tags")


class CaseFromAlertRequest(BaseModel):
    title: Optional[str] = Field(default=None, max_length=200, description="Optional custom title")
    description: Optional[str] = Field(default=None, max_length=5000, description="Optional custom description")
    priority: Optional[str] = Field(default="MEDIUM", description="LOW | MEDIUM | HIGH | CRITICAL")
    tags: List[str] = Field(default_factory=list, description="Categorization tags")


class CaseStatusUpdateRequest(BaseModel):
    status: str = Field(..., description="Target status: OPEN | INVESTIGATING | RESOLVED | CLOSED")
    reason: Optional[str] = Field(None, max_length=1000, description="Optional explanation for transition")


class CaseAssignRequest(BaseModel):
    assigned_to_user_id: str = Field(..., description="User ID of assigned analyst")
    notes: Optional[str] = Field(None, max_length=1000, description="Optional assignment instructions")


class CaseNoteCreateRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000, description="Note text")


class CaseResolveRequest(BaseModel):
    resolution_type: str = Field(
        ...,
        description="BENIGN | FALSE_POSITIVE | CONFIRMED_INCIDENT | ACCOUNT_COMPROMISE | POLICY_VIOLATION | UNDETERMINED",
    )
    summary: str = Field(..., min_length=3, max_length=2000, description="Resolution rationale and findings")
    notes: Optional[str] = Field(None, max_length=2000, description="Optional closing notes")


class CaseReopenRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=1000, description="Mandatory reason for reopening case")


class CaseChecklistItemState(BaseModel):
    step_index: int = Field(..., ge=0, description="Zero-based checklist step index")
    step_text: Optional[str] = Field(default=None, description="Step guidance text for alignment across regenerations")
    completed: bool = Field(default=False, description="Completion status")
    updated_at: Optional[str] = None
    updated_by: Optional[CaseUserRef] = None


class CaseChecklistUpdateRequest(BaseModel):
    step_index: int = Field(..., ge=0, le=100, description="Zero-based checklist step index")
    completed: bool = Field(..., description="Whether the investigation step is completed")
    step_text: Optional[str] = Field(default=None, max_length=2000, description="Optional step text snapshot")


class CaseChecklistResponse(BaseModel):
    case_id: str
    items: Dict[str, CaseChecklistItemState] = Field(default_factory=dict)
    completed_count: int = 0
    total_tracked: int = 0


class CaseSchema(BaseModel):
    case_id: str = Field(..., description="Deterministic human-readable ID e.g. CASE-20260920-0001")
    title: str
    description: str
    severity: str
    status: str
    priority: str
    assigned_to: Optional[CaseUserRef] = None
    created_by: CaseUserRef
    related_alert_ids: List[str] = Field(default_factory=list)
    affected_user_ids: List[str] = Field(default_factory=list)
    source: str = Field(..., description="CERT | SIMULATOR | MIXED | MANUAL")
    is_simulated: bool = False
    tags: List[str] = Field(default_factory=list)
    notes: List[CaseNote] = Field(default_factory=list)
    timeline: List[CaseTimelineEvent] = Field(default_factory=list)
    resolution: Optional[CaseResolution] = None
    created_at: str
    updated_at: str
    resolved_at: Optional[str] = None
    closed_at: Optional[str] = None
    alerts_detail: Optional[List[Dict[str, Any]]] = Field(default=None, description="Populated alert records")
    related_alerts: Optional[List[Dict[str, Any]]] = Field(default=None, description="Populated alert records alias")
    investigation_checklist: Dict[str, CaseChecklistItemState] = Field(
        default_factory=dict,
        description="Persisted investigation step checklist completion state keyed by step index",
    )

    def __init__(self, **data):
        if "alerts_detail" in data and "related_alerts" not in data:
            data["related_alerts"] = data["alerts_detail"]
        elif "related_alerts" in data and "alerts_detail" not in data:
            data["alerts_detail"] = data["related_alerts"]
        super().__init__(**data)


class CaseListResponse(BaseModel):
    items: List[CaseSchema]
    cases: Optional[List[CaseSchema]] = None
    total: int
    page: int
    limit: int
    pages: int
    total_pages: Optional[int] = None

    def __init__(self, **data):
        if "items" in data and "cases" not in data:
            data["cases"] = data["items"]
        elif "cases" in data and "items" not in data:
            data["items"] = data["cases"]
        if "pages" in data and "total_pages" not in data:
            data["total_pages"] = data["pages"]
        elif "total_pages" in data and "pages" not in data:
            data["pages"] = data["total_pages"]
        super().__init__(**data)


class CaseStatsResponse(BaseModel):
    total_cases: int
    open_cases: int
    investigating_cases: int
    resolved_cases: int
    closed_cases: int
    critical_cases: int
    high_cases: int
    medium_cases: int
    low_cases: int
    real_cases: int
    simulated_cases: int
    manual_cases: int = 0
    mixed_cases: int = 0
    by_status: Dict[str, int] = Field(default_factory=dict)
    by_severity: Dict[str, int] = Field(default_factory=dict)
    by_source: Dict[str, int] = Field(default_factory=dict)


# -----------------------------------------------------------------------------
# Phase 14A: Advanced AI Investigation Schemas
# -----------------------------------------------------------------------------

class KeyIndicatorItem(BaseModel):
    feature: str
    observed_value: Union[int, float]
    baseline_mean: float
    z_score: float
    interpretation: str


class PossibleRiskCategoryItem(BaseModel):
    category: str
    evidence: str
    confidence: float = Field(..., ge=0.0, le=1.0, description="Confidence in this category association (0.0 to 1.0)")


class KnowledgeSourceCitationItem(BaseModel):
    document_id: str = Field(..., description="Unique ID of the cited knowledge document")
    title: str = Field(..., description="Document title")
    category: str = Field(..., description="Knowledge domain category")
    section: Optional[str] = Field(default=None, description="Section heading from playbook")
    chunk_index: int = Field(default=0, description="Index of the chunk in document")
    similarity_score: Optional[float] = Field(default=None, description="Semantic similarity relevance score")


class CaseInvestigationBriefSchema(BaseModel):
    incident_summary: str = Field(..., description="Executive summary of the case and anomalous behavior")
    what_happened: str = Field(..., description="Factual description of the events observed across alerts")
    ml_detection_explanation: str = Field(..., description="Technical explanation of why the Isolation Forest model flagged the behavior")
    key_indicators: List[KeyIndicatorItem] = Field(default_factory=list, description="Primary anomalous behavioral metrics and z-scores")
    behavioral_story: str = Field(..., description="Chronological narrative of the observed user actions and deviations")
    possible_risk_categories: List[PossibleRiskCategoryItem] = Field(default_factory=list, description="Potential risk areas based strictly on supplied evidence")
    evidence_supporting_concern: List[str] = Field(default_factory=list, description="Specific factual metrics and deviations that warrant investigation")
    evidence_gaps: List[str] = Field(default_factory=list, description="Explicitly identified telemetry or context missing from the evidence package")
    recommended_investigation_steps: List[str] = Field(default_factory=list, description="Actionable, practical SOC triage steps for analysts")
    analyst_questions: List[str] = Field(default_factory=list, description="Targeted questions an investigator should seek to answer")
    confidence: float = Field(default=0.8, ge=0.0, le=1.0, description="Confidence in behavioral interpretation (NOT probability of malice)")
    knowledge_sources: List[KnowledgeSourceCitationItem] = Field(
        default_factory=list,
        description="Retrieved playbook and policy chunks cited in this investigation"
    )
    retrieved_knowledge_summary: Optional[str] = Field(
        default=None,
        description="Summary of procedural investigation guidance retrieved from the security knowledge base"
    )
    disclaimer: str = Field(
        default="AI-generated investigation assistance. An anomaly does not establish malicious intent.",
        description="Mandatory SOC disclaimer",
    )


class CaseInvestigateRequest(BaseModel):
    force_regenerate: bool = Field(default=False, description="Force re-generation bypassing cache")


class RAGInvestigationMetadata(BaseModel):
    enabled: bool = True
    query: Optional[str] = None
    categories: List[str] = Field(default_factory=list)
    retrieved_chunks: int = 0
    knowledge_base_available: bool = True
    latency_ms: Optional[float] = None


class CaseInvestigationResponse(BaseModel):
    case_id: str
    gemini_model: str
    model_version: str
    generated_at: str
    source: str
    is_simulated: bool
    status: str
    is_fallback: bool
    brief: CaseInvestigationBriefSchema
    cached: bool = False
    rag_metadata: Optional[RAGInvestigationMetadata] = None


# -----------------------------------------------------------------------------
# Phase 14B: RAG Knowledge Base Schemas
# -----------------------------------------------------------------------------

class RAGDocumentMetadata(BaseModel):
    document_id: str
    title: str
    filename: str
    category: str = Field(..., description="INSIDER_THREAT, REMOVABLE_MEDIA, EMAIL_SECURITY, ACCOUNT_COMPROMISE, INCIDENT_RESPONSE, POLICY, GENERAL")
    source_type: str = Field(default="PLAYBOOK", description="PLAYBOOK, POLICY, FRAMEWORK, INTERNAL, REFERENCE")
    source_name: str = Field(default="SentinelAI Project Knowledge Base")
    version: str = "1.0"
    checksum: str = Field(..., description="SHA-256 digest of document text")
    chunk_count: int = 0
    language: str = "en"
    status: str = Field(default="ACTIVE", description="ACTIVE or DISABLED")
    created_at: str
    updated_at: str


class RAGDocumentUploadResponse(BaseModel):
    document: RAGDocumentMetadata
    already_exists: bool = False
    message: str


class RAGDocumentListResponse(BaseModel):
    documents: List[RAGDocumentMetadata]
    total: int


class RAGChunkItem(BaseModel):
    chunk_id: str
    document_id: str
    chunk_index: int
    text: str
    category: str
    source_type: str
    metadata: Dict[str, Any] = Field(default_factory=dict)


class RAGSearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=1000, description="Investigation inquiry or keyword query")
    top_k: int = Field(default=5, ge=1, le=10, description="Maximum number of relevant chunks (1-10)")
    category: Optional[str] = Field(default=None, description="Filter by document category")
    source_type: Optional[str] = Field(default=None, description="Filter by source type")
    document_id: Optional[str] = Field(default=None, description="Filter by specific document ID")


class RAGSearchResultItem(BaseModel):
    chunk_id: str
    document_id: str
    text: str
    score: float = Field(..., ge=0.0, le=1.0, description="Semantic cosine similarity relevance score")
    title: str
    category: str
    source_name: str
    chunk_index: int


class RAGSearchResponse(BaseModel):
    results: List[RAGSearchResultItem] = Field(default_factory=list)
    knowledge_base_available: bool
    total_matched: int = 0
    query: str
    message: Optional[str] = None


class RAGHealthResponse(BaseModel):
    enabled: bool = True
    documents: int = 0
    chunks: int = 0
    vector_index_ready: bool = True
    embedding_model: str
    last_ingestion: Optional[str] = None




