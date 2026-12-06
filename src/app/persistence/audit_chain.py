"""Tamper-evident, hash-chained immutable audit logging service."""

from datetime import datetime, timezone
import hashlib
import json
from typing import Any
import uuid

from sqlalchemy import event, select
from sqlalchemy.orm import Session

from app.detection.pii_pci import scrub_sensitive_text
from app.persistence.models import AuditEvaluationModel, AuditLogModel

GENESIS_HASH = "0" * 64


class ImmutableAuditHistoryError(RuntimeError):
    """Raised if any code attempts to modify or delete immutable audit history."""


@event.listens_for(AuditLogModel, "before_update")
@event.listens_for(AuditLogModel, "before_delete")
def _forbid_audit_log_mutation(_mapper, _connection, _target) -> None:
    raise ImmutableAuditHistoryError("AuditLogModel records are append-only and immutable.")


@event.listens_for(AuditEvaluationModel, "before_update")
@event.listens_for(AuditEvaluationModel, "before_delete")
def _forbid_audit_evaluation_mutation(_mapper, _connection, _target) -> None:
    raise ImmutableAuditHistoryError("AuditEvaluationModel records are immutable.")


def _scrub_nested(value: Any) -> Any:
    if isinstance(value, str):
        return scrub_sensitive_text(value)
    if isinstance(value, dict):
        return {k: _scrub_nested(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_nested(v) for v in value]
    return value


def _compute_entry_hash(
    *,
    entry_id: str,
    prev_hash: str,
    event_type: str,
    call_id: str | None,
    evaluation_id: str | None,
    actor: str,
    details: dict[str, Any],
    created_at_iso: str,
) -> str:
    canonical_details = json.dumps(
        details, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    )
    material = "|".join(
        [
            prev_hash,
            entry_id,
            event_type,
            call_id or "",
            evaluation_id or "",
            actor,
            canonical_details,
            created_at_iso,
        ]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class AuditLogService:
    """Appends and verifies hash-chained, PII-scrubbed, immutable audit records."""

    def __init__(self) -> None:
        self._cached_last_hash: str | None = None

    def invalidate_cache(self) -> None:
        """Reset cached tail hash (must be called after any transaction rollback)."""
        self._cached_last_hash = None

    def append(
        self,
        session: Session,
        *,
        event_type: str,
        actor: str,
        details: dict[str, Any],
        call_id: str | None = None,
        evaluation_id: str | None = None,
        use_cache: bool = False,
    ) -> AuditLogModel:
        """Append a single immutable hash-chained record to `audit_logs`."""
        if use_cache and self._cached_last_hash is not None:
            prev_hash = self._cached_last_hash
        else:
            last_hash = session.scalar(
                select(AuditLogModel.entry_hash).order_by(AuditLogModel.seq_no.desc()).limit(1)
            )
            prev_hash = last_hash or GENESIS_HASH

        entry_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()

        sanitized_details = _scrub_nested(details)

        entry_hash = _compute_entry_hash(
            entry_id=entry_id,
            prev_hash=prev_hash,
            event_type=event_type,
            call_id=call_id,
            evaluation_id=evaluation_id,
            actor=actor,
            details=sanitized_details,
            created_at_iso=now_iso,
        )

        record = AuditLogModel(
            id=entry_id,
            event_type=event_type,
            call_id=call_id,
            evaluation_id=evaluation_id,
            actor=actor,
            details_json={**sanitized_details, "_hash_ts": now_iso},
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=now,
        )
        session.add(record)
        if not use_cache:
            session.flush()
        self._cached_last_hash = entry_hash
        return record

    def build_entry_dict(
        self,
        session: Session,
        *,
        event_type: str,
        actor: str,
        details: dict[str, Any],
        call_id: str | None = None,
        evaluation_id: str | None = None,
    ) -> dict[str, Any]:
        """Build a hash-chained audit row dictionary for Core bulk inserts."""
        if self._cached_last_hash is not None:
            prev_hash = self._cached_last_hash
        else:
            last_hash = session.scalar(
                select(AuditLogModel.entry_hash).order_by(AuditLogModel.seq_no.desc()).limit(1)
            )
            prev_hash = last_hash or GENESIS_HASH

        entry_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        sanitized_details = _scrub_nested(details)

        entry_hash = _compute_entry_hash(
            entry_id=entry_id,
            prev_hash=prev_hash,
            event_type=event_type,
            call_id=call_id,
            evaluation_id=evaluation_id,
            actor=actor,
            details=sanitized_details,
            created_at_iso=now_iso,
        )
        self._cached_last_hash = entry_hash
        return {
            "id": entry_id,
            "event_type": event_type,
            "call_id": call_id,
            "evaluation_id": evaluation_id,
            "actor": actor,
            "details_json": {**sanitized_details, "_hash_ts": now_iso},
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "created_at": now,
        }

    def verify_chain(self, session: Session) -> bool:
        """Stream and verify hash linkage and entry integrity across all audit log rows."""
        stmt = select(
            AuditLogModel.id,
            AuditLogModel.event_type,
            AuditLogModel.call_id,
            AuditLogModel.evaluation_id,
            AuditLogModel.actor,
            AuditLogModel.details_json,
            AuditLogModel.prev_hash,
            AuditLogModel.entry_hash,
            AuditLogModel.created_at,
        ).order_by(AuditLogModel.seq_no.asc())

        expected_prev = GENESIS_HASH
        for row in session.execute(stmt).yield_per(2000):
            if row.prev_hash != expected_prev:
                return False
            details_copy = dict(row.details_json)
            hash_ts = details_copy.pop("_hash_ts", row.created_at.isoformat())
            recomputed = _compute_entry_hash(
                entry_id=row.id,
                prev_hash=row.prev_hash,
                event_type=row.event_type,
                call_id=row.call_id,
                evaluation_id=row.evaluation_id,
                actor=row.actor,
                details=details_copy,
                created_at_iso=hash_ts,
            )
            if recomputed != row.entry_hash:
                return False
            expected_prev = row.entry_hash
        return True
