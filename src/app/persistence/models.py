"""SQLite-compatible and PostgreSQL-portable SQLAlchemy 2.0 ORM models."""

from datetime import datetime, timezone
from typing import Any
import uuid

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    Numeric,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.persistence.database import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class PolicyVersionModel(Base):
    __tablename__ = "policy_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    version: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    policy_sha256: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    definition_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class BatchJobModel(Base):
    __tablename__ = "batch_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    source_name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    total_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    processed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    quarantined_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duplicate_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)


class CallModel(Base):
    __tablename__ = "calls"
    __table_args__ = (
        UniqueConstraint("external_call_id", name="uq_call_external_id"),
        Index("idx_calls_ingested_at", "ingested_at"),
        Index("idx_calls_agent_id", "agent_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    external_call_id: Mapped[str] = mapped_column(String(128), nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    batch_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("batch_jobs.id", ondelete="SET NULL"), nullable=True
    )
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    channel: Mapped[str] = mapped_column(String(64), nullable=False, default="voice")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    completeness_status: Mapped[str] = mapped_column(String(32), nullable=False)
    was_obfuscated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    turns: Mapped[list["CallTurnModel"]] = relationship(
        back_populates="call", cascade="all, delete-orphan", order_by="CallTurnModel.turn_index"
    )
    events: Mapped[list["CallEventModel"]] = relationship(
        back_populates="call", cascade="all, delete-orphan", order_by="CallEventModel.event_index"
    )
    evaluations: Mapped[list["AuditEvaluationModel"]] = relationship(
        back_populates="call", cascade="all, delete-orphan", order_by="AuditEvaluationModel.evaluated_at.desc()"
    )


class CallTurnModel(Base):
    __tablename__ = "call_turns"
    __table_args__ = (
        UniqueConstraint("call_id", "turn_index", name="uq_call_turn_idx"),
        Index("idx_turns_call_id", "call_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    call_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("calls.id", ondelete="CASCADE"), nullable=False
    )
    turn_index: Mapped[int] = mapped_column(Integer, nullable=False)
    speaker: Mapped[str] = mapped_column(String(32), nullable=False)
    raw_text_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    normalized_text: Mapped[str] = mapped_column(Text, nullable=False)
    timestamp_ms: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    asr_confidence: Mapped[float | None] = mapped_column(Numeric(4, 3), nullable=True)
    has_injection: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    call: Mapped["CallModel"] = relationship(back_populates="turns")


class CallEventModel(Base):
    __tablename__ = "call_events"
    __table_args__ = (
        UniqueConstraint("call_id", "event_index", name="uq_call_event_idx"),
        Index("idx_events_call_type", "call_id", "event_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    call_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("calls.id", ondelete="CASCADE"), nullable=False
    )
    event_index: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    actor: Mapped[str] = mapped_column(String(32), nullable=False)
    timestamp_ms: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    call: Mapped["CallModel"] = relationship(back_populates="events")


class AuditEvaluationModel(Base):
    __tablename__ = "audit_evaluations"
    __table_args__ = (
        UniqueConstraint("call_id", "policy_version_id", name="uq_eval_call_policy"),
        Index("idx_eval_risk_cat", "risk_category", "evaluated_at"),
        Index("idx_eval_status", "overall_status", "evaluated_at"),
        Index("idx_eval_call_id", "call_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    call_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("calls.id", ondelete="CASCADE"), nullable=False
    )
    policy_version_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("policy_versions.id"), nullable=False
    )
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    risk_score: Mapped[float] = mapped_column(Numeric(5, 2), nullable=False)
    risk_category: Mapped[str] = mapped_column(String(16), nullable=False)
    overall_status: Mapped[str] = mapped_column(String(16), nullable=False)
    score_breakdown_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    violation_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_invariants: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    call: Mapped["CallModel"] = relationship(back_populates="evaluations")
    violations: Mapped[list["PolicyViolationModel"]] = relationship(
        back_populates="evaluation", cascade="all, delete-orphan"
    )
    invariant_results: Mapped[list["InvariantResultModel"]] = relationship(
        back_populates="evaluation", cascade="all, delete-orphan"
    )


class PolicyViolationModel(Base):
    __tablename__ = "policy_violations"
    __table_args__ = (
        Index("idx_violations_eval", "evaluation_id"),
        Index("idx_violations_cat_sev", "category", "severity"),
        Index("idx_violations_conf", "confidence_status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    evaluation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_evaluations.id", ondelete="CASCADE"), nullable=False
    )
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence_status: Mapped[str] = mapped_column(String(16), nullable=False, default="CONFIRMED")
    confidence_score: Mapped[float] = mapped_column(Numeric(4, 3), nullable=False, default=1.0)
    turn_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    event_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    timestamp_ms: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    segment_ref: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    evidence_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    context_summary: Mapped[str | None] = mapped_column(Text, nullable=True)

    evaluation: Mapped["AuditEvaluationModel"] = relationship(back_populates="violations")


class InvariantResultModel(Base):
    __tablename__ = "invariant_results"
    __table_args__ = (
        Index("idx_inv_eval", "evaluation_id"),
        Index("idx_inv_id_status", "invariant_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    evaluation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_evaluations.id", ondelete="CASCADE"), nullable=False
    )
    invariant_id: Mapped[str] = mapped_column(String(32), nullable=False)
    invariant_name: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    trigger_turn: Mapped[int | None] = mapped_column(Integer, nullable=True)
    trigger_event: Mapped[int | None] = mapped_column(Integer, nullable=True)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    evaluation: Mapped["AuditEvaluationModel"] = relationship(back_populates="invariant_results")


class AlertModel(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("idx_alerts_status_sev", "status", "severity", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    evaluation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_evaluations.id", ondelete="CASCADE"), nullable=False
    )
    call_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("calls.id", ondelete="CASCADE"), nullable=False
    )
    dedup_key: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="OPEN")
    acknowledged_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class QuarantinedInputModel(Base):
    __tablename__ = "quarantined_inputs"
    __table_args__ = (Index("idx_quarantine_batch", "batch_id", "quarantined_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    batch_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("batch_jobs.id", ondelete="SET NULL"), nullable=True
    )
    external_call_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    raw_payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_excerpt: Mapped[str] = mapped_column(Text, nullable=False)
    error_code: Mapped[str] = mapped_column(String(64), nullable=False)
    error_details: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    quarantined_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)


class AuditLogModel(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("idx_audit_logs_call", "call_id", "created_at"),)

    seq_no: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    id: Mapped[str] = mapped_column(String(36), nullable=False, unique=True, default=_uuid)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    call_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    evaluation_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
