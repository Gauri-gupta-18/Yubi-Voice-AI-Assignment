"""Strongly typed domain models for policy violations, invariants, risk, and audit records."""

from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field

from app.domain.enums import (
    FindingConfidence,
    InvariantStatus,
    RiskCategory,
    Severity,
    ViolationCategory,
)


class DetectionFinding(BaseModel):
    """Single deterministic policy violation or uncertain finding detected in a call."""

    rule_id: str
    rule_name: str
    policy_id: str = ""
    policy_version: str = ""
    category: ViolationCategory
    severity: Severity
    confidence_status: FindingConfidence = FindingConfidence.CONFIRMED
    confidence_score: float = Field(default=1.0, ge=0.0, le=1.0)
    turn_index: int | None = None
    event_index: int | None = None
    timestamp_ms: int | None = None
    segment_ref: str = ""
    raw_match: str = ""
    evidence_redacted: str
    explanation: str
    context_summary: str | None = None


class InvariantResult(BaseModel):
    """Result of evaluating one formal safety invariant on a call."""

    invariant_id: str
    invariant_name: str
    status: InvariantStatus
    severity: Severity
    trigger_turn: int | None = None
    trigger_event: int | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class RiskAssessment(BaseModel):
    """Explainable deterministic risk score, category, explanation, and remediation actions."""

    risk_score: float = Field(ge=0.0, le=100.0)
    risk_category: RiskCategory
    overall_status: InvariantStatus
    score_breakdown: dict[str, Any] = Field(default_factory=dict)
    explanation: str = ""
    recommended_actions: list[str] = Field(default_factory=list)


class AuditRecord(BaseModel):
    """Hash-chained immutable audit log domain record."""

    seq_no: int | None = None
    id: str
    event_type: str
    call_id: str | None = None
    evaluation_id: str | None = None
    actor: str
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str
    created_at: datetime
