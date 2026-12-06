"""Strongly typed Pydantic v2 schemas for call ingestion, evaluations, violations, and responses."""

from datetime import datetime
from typing import Any, Generic, TypeVar
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.domain.enums import (
    CompletenessStatus,
    FindingConfidence,
    InvariantStatus,
    RiskCategory,
    Severity,
    SpeakerRole,
    ViolationCategory,
)

T = TypeVar("T")


class RawTurnInput(BaseModel):
    """Input transcript turn submitted by a voice agent platform."""

    model_config = ConfigDict(extra="ignore")

    speaker: str = Field(min_length=1, max_length=64)
    text: str = Field(min_length=0, max_length=8000)
    timestamp_ms: int | None = Field(default=None, ge=0)
    sequence: int | None = Field(default=None, ge=0)
    asr_confidence: float | None = Field(default=None, ge=0.0, le=1.0)


class RawEventInput(BaseModel):
    """Input structured call event (consent, auth, tool invocation, escalation, hangup)."""

    model_config = ConfigDict(extra="ignore")

    event_type: str = Field(min_length=1, max_length=64)
    actor: str = Field(default="SYSTEM", min_length=1, max_length=64)
    timestamp_ms: int | None = Field(default=None, ge=0)
    sequence: int | None = Field(default=None, ge=0)
    payload: dict[str, Any] = Field(default_factory=dict)


class CallIngestRequest(BaseModel):
    """Single voice-agent call payload accepted at the ingestion boundary."""

    model_config = ConfigDict(extra="forbid")

    external_call_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    channel: str = Field(default="voice", min_length=1, max_length=64)
    started_at: datetime | None = None
    ended_at: datetime | None = None
    duration_seconds: int | None = Field(default=None, ge=0)
    policy_version: str | None = Field(default=None, max_length=64)
    turns: list[RawTurnInput] = Field(default_factory=list, max_length=500)
    events: list[RawEventInput] = Field(default_factory=list, max_length=500)
    metadata: dict[str, Any] = Field(default_factory=dict)
    truncated: bool = False

    @field_validator("external_call_id", "agent_id", "channel")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Identifier cannot be blank or whitespace-only.")
        return cleaned


class BatchIngestRequest(BaseModel):
    """Batch ingestion payload supporting mixed valid and malformed items."""

    model_config = ConfigDict(extra="forbid")

    source_name: str = Field(default="api-batch", min_length=1, max_length=255)
    policy_version: str | None = Field(default=None, max_length=64)
    calls: list[dict[str, Any]] = Field(min_length=1, max_length=5000)


class PolicyViolationDTO(BaseModel):
    """Serialized policy violation or uncertain finding returned in API responses."""

    id: str | None = None
    policy_id: str = ""
    policy_version: str = ""
    rule_id: str
    category: ViolationCategory
    severity: Severity
    confidence_status: FindingConfidence = FindingConfidence.CONFIRMED
    confidence_score: float = 1.0
    turn_index: int | None = None
    event_index: int | None = None
    timestamp_ms: int | None = None
    segment_ref: str = ""
    evidence_redacted: str
    explanation: str
    context_summary: str | None = None


class InvariantResultDTO(BaseModel):
    """Serialized safety invariant verification result."""

    invariant_id: str
    invariant_name: str
    status: InvariantStatus
    severity: Severity
    trigger_turn: int | None = None
    trigger_event: int | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class RiskAssessmentDTO(BaseModel):
    """Serialized risk score, categorization breakdown, explanation, and remediations."""

    risk_score: float
    risk_category: RiskCategory
    overall_status: InvariantStatus
    score_breakdown: dict[str, Any] = Field(default_factory=dict)
    explanation: str = ""
    recommended_actions: list[str] = Field(default_factory=list)


class AuditEvaluationDTO(BaseModel):
    """Full audit evaluation summary for a call under a specific policy version."""

    evaluation_id: str
    call_id: str
    external_call_id: str
    policy_version: str
    risk_score: float
    risk_category: RiskCategory
    overall_status: InvariantStatus
    violation_count: int
    failed_invariants: int
    score_breakdown: dict[str, Any] = Field(default_factory=dict)
    explanation: str = ""
    recommended_actions: list[str] = Field(default_factory=list)
    evaluated_at: datetime
    violations: list[PolicyViolationDTO] = Field(default_factory=list)
    invariant_results: list[InvariantResultDTO] = Field(default_factory=list)


class CallIngestResponse(BaseModel):
    """Response returned after ingesting and auditing a single call."""

    call_id: str
    external_call_id: str
    payload_sha256: str
    completeness_status: CompletenessStatus
    is_duplicate: bool = False
    evaluation: AuditEvaluationDTO


class BatchItemOutcomeDTO(BaseModel):
    """Per-item outcome inside a batch ingestion summary."""

    index: int
    external_call_id: str | None = None
    status: str  # AUDITED, DUPLICATE, QUARANTINED, CONFLICT
    call_id: str | None = None
    risk_category: RiskCategory | None = None
    error: str | None = None


class BatchIngestResponse(BaseModel):
    """Batch ingestion execution summary."""

    batch_id: str
    source_name: str
    policy_version: str
    total_records: int
    audited_count: int
    duplicate_count: int
    quarantined_count: int
    conflict_count: int
    failed_count: int = 0
    outcomes: list[BatchItemOutcomeDTO] = Field(default_factory=list)


class CallTurnDTO(BaseModel):
    turn_index: int
    speaker: SpeakerRole
    normalized_text: str
    timestamp_ms: int | None = None
    asr_confidence: float | None = None
    has_injection: bool = False


class CallEventDTO(BaseModel):
    event_index: int
    event_type: str
    actor: SpeakerRole
    timestamp_ms: int | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class CallSummaryDTO(BaseModel):
    """Lightweight call item for paginated list endpoints."""

    call_id: str
    external_call_id: str
    agent_id: str
    channel: str
    completeness_status: CompletenessStatus
    was_obfuscated: bool
    ingested_at: datetime
    latest_policy_version: str | None = None
    risk_score: float | None = None
    risk_category: RiskCategory | None = None
    overall_status: InvariantStatus | None = None
    violation_count: int = 0
    failed_invariants: int = 0


class CallDetailDTO(BaseModel):
    """Full forensic view of a call, its normalized timeline, and evaluations."""

    call_id: str
    external_call_id: str
    payload_sha256: str
    agent_id: str
    channel: str
    started_at: datetime | None = None
    ended_at: datetime | None = None
    duration_seconds: int | None = None
    completeness_status: CompletenessStatus
    was_obfuscated: bool
    metadata: dict[str, Any] = Field(default_factory=dict)
    ingested_at: datetime
    turns: list[CallTurnDTO] = Field(default_factory=list)
    events: list[CallEventDTO] = Field(default_factory=list)
    evaluations: list[AuditEvaluationDTO] = Field(default_factory=list)


class ViolationListingDTO(BaseModel):
    """Flattened policy violation item for `/api/v1/violations`."""

    id: str
    evaluation_id: str
    call_id: str
    external_call_id: str
    policy_id: str = ""
    policy_version: str
    rule_id: str
    category: ViolationCategory
    severity: Severity
    confidence_status: FindingConfidence = FindingConfidence.CONFIRMED
    confidence_score: float = 1.0
    detection_method: str = "Deterministic Rule Engine"
    turn_index: int | None = None
    event_index: int | None = None
    timestamp_ms: int | None = None
    segment_ref: str = ""
    evidence_redacted: str
    explanation: str
    context_summary: str | None = None
    recommended_actions: list[str] = Field(default_factory=list)
    evaluated_at: datetime


class AuditRecordDTO(BaseModel):
    """Immutable hash-chained audit log record for `/api/v1/audits`."""

    seq_no: int
    id: str
    event_type: str
    call_id: str | None = None
    evaluation_id: str | None = None
    actor: str
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str
    created_at: datetime


class PaginatedResponse(BaseModel, Generic[T]):
    """Standardized paginated envelope."""

    items: list[T]
    total: int
    page: int
    page_size: int
    has_next: bool


class TimeSeriesPointDTO(BaseModel):
    """Time-bucketed call volume, violation, and latency telemetry."""

    bucket: str
    calls_count: int
    safe_count: int
    violation_count: int
    critical_count: int
    avg_latency_ms: float


class TopViolatedRuleDTO(BaseModel):
    """Frequently violated policy rule aggregate."""

    rule_id: str
    category: str
    severity: str
    policy_version: str
    count: int


class BatchJobDTO(BaseModel):
    """Persisted batch job status for System Health."""

    id: str
    source_name: str
    status: str
    total_records: int
    processed_count: int
    quarantined_count: int
    duplicate_count: int
    policy_version: str
    started_at: datetime
    completed_at: datetime | None = None
    error_summary: str | None = None


class SystemStatusDTO(BaseModel):
    """Live system health, queue/batch jobs, worker telemetry, and audit integrity."""

    api_status: str
    app_name: str
    app_version: str
    database_status: str
    database_dialect: str
    active_policy_version: str
    active_policy_sha256: str
    audit_chain_valid: bool
    total_audit_log_entries: int
    total_batch_jobs: int
    running_batch_jobs: int
    failed_batch_jobs: int
    quarantined_inputs: int
    open_alerts: int
    calls_per_minute: float
    average_latency_ms: float
    worker_info: dict[str, Any]
    recent_batches: list[BatchJobDTO] = Field(default_factory=list)
    registered_policies: list[dict[str, Any]] = Field(default_factory=list)


class MetricsSummaryDTO(BaseModel):
    """Aggregated monitoring statistics for `/api/v1/metrics`."""

    total_calls: int
    total_evaluations: int
    safe_calls: int
    total_violations: int
    critical_incidents: int
    compliance_rate: float
    average_processing_latency_ms: float
    calls_per_minute: float
    total_quarantined: int
    total_open_alerts: int
    average_risk_score: float
    risk_distribution: dict[str, int]
    evaluation_status_distribution: dict[str, int]
    completeness_distribution: dict[str, int]
    violations_by_category: dict[str, int]
    invariant_failure_counts: dict[str, int]
    top_violated_rules: list[TopViolatedRuleDTO] = Field(default_factory=list)
    time_series: list[TimeSeriesPointDTO] = Field(default_factory=list)
    active_policy_version: str


class HealthResponse(BaseModel):
    """Service readiness and health payload."""

    status: str
    app_name: str
    app_version: str
    database_status: str
    database_dialect: str
    active_policy_version: str
    active_policy_sha256: str

