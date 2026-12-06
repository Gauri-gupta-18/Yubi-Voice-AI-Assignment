"""End-to-end deterministic audit orchestrator with concurrency safety, idempotency, and system invariants."""

from datetime import datetime, timezone
import hashlib
import itertools
import json
import logging
import os
import threading
import time
from typing import Any, Callable, Iterable
import uuid

from sqlalchemy import insert, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from app.alerting.service import AlertingService
from app.detection.engine import SafetyDetectionEngine
from app.detection.pii_pci import mask_digits_in_text
from app.domain.call import NormalizedCall, NormalizedEvent, NormalizedTurn
from app.domain.enums import BatchStatus, CompletenessStatus, InvariantStatus, SpeakerRole
from app.ingestion.schemas import (
    BatchIngestRequest,
    BatchIngestResponse,
    BatchItemOutcomeDTO,
    CallIngestRequest,
    CallIngestResponse,
)
from app.ingestion.validator import compute_payload_sha256, validate_raw_call_dict
from app.invariants.engine import InvariantVerificationEngine
from app.invariants.system_invariants import SystemInvariantVerifier
from app.normalization.service import NormalizationService
from app.persistence.audit_chain import AuditLogService
from app.persistence.models import (
    AuditEvaluationModel,
    BatchJobModel,
    CallEventModel,
    CallModel,
    CallTurnModel,
    InvariantResultModel,
    PolicyViolationModel,
    QuarantinedInputModel,
)
from app.policies.registry import PolicyRegistry
from app.reporting.service import evaluation_to_dto
from app.scoring.calculator import RiskScoringEngine

logger = logging.getLogger("voiceguard.pipeline")
_MONO_COUNTER = itertools.count()


def _monotonic_uuid() -> str:
    """Generate a time-and-sequence-ordered 36-char UUID string to keep B-tree inserts sequential."""
    ts_ms = int(time.time() * 1000) & 0xFFFFFFFFFFFF
    seq = next(_MONO_COUNTER) & 0xFFFF
    rand_tail = int.from_bytes(os.urandom(8), "big")
    p1 = (ts_ms >> 16) & 0xFFFFFFFF
    p2 = ts_ms & 0xFFFF
    p3 = 0x7000 | (seq & 0x0FFF)
    p4 = 0x8000 | ((rand_tail >> 48) & 0x3FFF)
    p5 = rand_tail & 0xFFFFFFFFFFFF
    return f"{p1:08x}-{p2:04x}-{p3:04x}-{p4:04x}-{p5:012x}"


class DuplicateCallConflictError(ValueError):
    """Raised when an existing external_call_id is re-submitted with a different payload."""


class DatabasePersistenceError(RuntimeError):
    """Raised when a transactional DB error prevents safe audit persistence."""


class CallNotFoundError(LookupError):
    """Raised when a requested call does not exist for reprocessing."""


class AuditPipelineOrchestrator:
    """Coordinates deterministic auditing with concurrency locking, idempotency, and SYS-001..SYS-010 checks."""

    def __init__(
        self,
        *,
        policy_registry: PolicyRegistry,
        normalizer: NormalizationService,
        detector: SafetyDetectionEngine,
        invariant_engine: InvariantVerificationEngine,
        scorer: RiskScoringEngine,
        audit_log_service: AuditLogService,
        alerting_service: AlertingService,
        system_verifier: SystemInvariantVerifier | None = None,
        batch_chunk_size: int = 250,
    ) -> None:
        self._policy_registry = policy_registry
        self._normalizer = normalizer
        self._detector = detector
        self._invariant_engine = invariant_engine
        self._scorer = scorer
        self._audit_log = audit_log_service
        self._alerting = alerting_service
        self._system_verifier = system_verifier or SystemInvariantVerifier()
        self._batch_chunk_size = batch_chunk_size
        self._write_lock = threading.RLock()

    def process_single_call(
        self,
        session: Session,
        request: CallIngestRequest,
        *,
        batch_id: str | None = None,
        actor: str = "api",
        commit: bool = True,
    ) -> CallIngestResponse:
        """Ingest, normalize, audit, verify invariants, and persist a call idempotently."""
        t_start = time.perf_counter()
        payload_sha256 = compute_payload_sha256(request)
        compiled_policy, policy_version_id = self._policy_registry.get(request.policy_version)

        # CPU-bound deterministic normalization & analysis outside DB write lock
        normalized = self._normalizer.normalize(request, payload_sha256)

        with self._write_lock:
            try:
                return self._persist_or_replay_locked(
                    session=session,
                    request=request,
                    normalized=normalized,
                    payload_sha256=payload_sha256,
                    compiled_policy=compiled_policy,
                    policy_version_id=policy_version_id,
                    batch_id=batch_id,
                    actor=actor,
                    commit=commit,
                    started_perf=t_start,
                )
            except IntegrityError:
                session.rollback()
                self._audit_log.invalidate_cache()
                # Concurrent duplicate race recovery: re-read canonical row
                existing = self._fetch_call_by_external_id(session, request.external_call_id)
                if existing is None:
                    raise DatabasePersistenceError(
                        "Database integrity error occurred during call ingestion."
                    )
                if existing.payload_sha256 != payload_sha256:
                    raise DuplicateCallConflictError(
                        f"Call '{request.external_call_id}' already exists with a different payload checksum."
                    )
                existing_eval = next(
                    (ev for ev in existing.evaluations if ev.policy_version_id == policy_version_id),
                    None,
                )
                if existing_eval is not None:
                    return CallIngestResponse(
                        call_id=existing.id,
                        external_call_id=existing.external_call_id,
                        payload_sha256=existing.payload_sha256,
                        completeness_status=existing.completeness_status,  # type: ignore[arg-type]
                        is_duplicate=True,
                        evaluation=evaluation_to_dto(existing_eval, existing.external_call_id),
                    )
                raise DatabasePersistenceError("Concurrent evaluation conflict during ingestion.")
            except DuplicateCallConflictError:
                session.rollback()
                self._audit_log.invalidate_cache()
                raise
            except SQLAlchemyError as exc:
                session.rollback()
                self._audit_log.invalidate_cache()
                logger.exception("database_persistence_failed", extra={"external_call_id": request.external_call_id})
                raise DatabasePersistenceError(f"Database persistence failed: {exc}") from exc

    def _fetch_call_by_external_id(self, session: Session, external_call_id: str) -> CallModel | None:
        return session.scalar(
            select(CallModel)
            .options(
                selectinload(CallModel.turns),
                selectinload(CallModel.events),
                selectinload(CallModel.evaluations).selectinload(AuditEvaluationModel.violations),
                selectinload(CallModel.evaluations).selectinload(AuditEvaluationModel.invariant_results),
            )
            .where(CallModel.external_call_id == external_call_id)
        )

    def _persist_or_replay_locked(
        self,
        *,
        session: Session,
        request: CallIngestRequest,
        normalized: NormalizedCall,
        payload_sha256: str,
        compiled_policy: Any,
        policy_version_id: str,
        batch_id: str | None,
        actor: str,
        commit: bool,
        started_perf: float | None = None,
    ) -> CallIngestResponse:
        existing_call = self._fetch_call_by_external_id(session, request.external_call_id)

        if existing_call is not None:
            if existing_call.payload_sha256 != payload_sha256:
                raise DuplicateCallConflictError(
                    f"Call '{request.external_call_id}' already exists with a different payload checksum."
                )

            existing_eval = next(
                (ev for ev in existing_call.evaluations if ev.policy_version_id == policy_version_id),
                None,
            )
            if existing_eval is not None:
                return CallIngestResponse(
                    call_id=existing_call.id,
                    external_call_id=existing_call.external_call_id,
                    payload_sha256=existing_call.payload_sha256,
                    completeness_status=existing_call.completeness_status,  # type: ignore[arg-type]
                    is_duplicate=True,
                    evaluation=evaluation_to_dto(existing_eval, existing_call.external_call_id),
                )

            findings = self._detector.detect(normalized, compiled_policy)
            invariant_results = self._invariant_engine.verify(normalized, compiled_policy, findings)
            assessment = self._scorer.score(normalized, compiled_policy, findings, invariant_results)
            elapsed_ms = round((time.perf_counter() - started_perf) * 1000.0, 2) if started_perf else 0.0
            eval_model = self._persist_evaluation_artifacts(
                session=session,
                call_model=existing_call,
                normalized=normalized,
                compiled_policy=compiled_policy,
                policy_version_id=policy_version_id,
                findings=findings,
                invariant_results=invariant_results,
                assessment=assessment,
                actor=actor,
                processing_ms=elapsed_ms,
            )
            if commit:
                session.commit()
            return CallIngestResponse(
                call_id=existing_call.id,
                external_call_id=existing_call.external_call_id,
                payload_sha256=existing_call.payload_sha256,
                completeness_status=normalized.completeness_status,
                is_duplicate=False,
                evaluation=evaluation_to_dto(eval_model, existing_call.external_call_id),
            )

        now = datetime.now(timezone.utc)
        call_model = CallModel(
            external_call_id=normalized.external_call_id,
            payload_sha256=normalized.payload_sha256,
            batch_id=batch_id,
            agent_id=normalized.agent_id,
            channel=normalized.channel,
            started_at=normalized.started_at,
            ended_at=normalized.ended_at,
            duration_seconds=normalized.duration_seconds,
            completeness_status=normalized.completeness_status.value,
            was_obfuscated=normalized.was_obfuscated,
            metadata_json={**normalized.metadata, "missing_signals": normalized.missing_signals},
            ingested_at=now,
        )
        session.add(call_model)
        session.flush()

        findings = self._detector.detect(normalized, compiled_policy)
        invariant_results = self._invariant_engine.verify(normalized, compiled_policy, findings)
        assessment = self._scorer.score(normalized, compiled_policy, findings, invariant_results)

        for t in normalized.turns:
            session.add(
                CallTurnModel(
                    call_id=call_model.id,
                    turn_index=t.turn_index,
                    speaker=t.speaker.value,
                    raw_text_hash=t.raw_text_hash,
                    normalized_text=t.normalized_text,
                    timestamp_ms=t.timestamp_ms,
                    asr_confidence=t.asr_confidence,
                    has_injection=t.has_injection,
                )
            )

        for ev in normalized.events:
            session.add(
                CallEventModel(
                    call_id=call_model.id,
                    event_index=ev.event_index,
                    event_type=ev.event_type,
                    actor=ev.actor.value,
                    timestamp_ms=ev.timestamp_ms,
                    payload_json=ev.payload,
                )
            )

        eval_model = self._persist_evaluation_artifacts(
            session=session,
            call_model=call_model,
            normalized=normalized,
            compiled_policy=compiled_policy,
            policy_version_id=policy_version_id,
            findings=findings,
            invariant_results=invariant_results,
            assessment=assessment,
            actor=actor,
            processing_ms=round((time.perf_counter() - started_perf) * 1000.0, 2) if started_perf else 0.0,
        )
        if commit:
            session.commit()

        return CallIngestResponse(
            call_id=call_model.id,
            external_call_id=call_model.external_call_id,
            payload_sha256=call_model.payload_sha256,
            completeness_status=normalized.completeness_status,
            is_duplicate=False,
            evaluation=evaluation_to_dto(eval_model, call_model.external_call_id),
        )

    def reprocess_call(
        self,
        session: Session,
        call_identifier: str,
        *,
        policy_version: str | None = None,
        actor: str = "reprocess",
    ) -> CallIngestResponse:
        """Idempotently reprocess an already-persisted call under a specified or active policy version."""
        compiled_policy, policy_version_id = self._policy_registry.get(policy_version)

        with self._write_lock:
            call_model = session.scalar(
                select(CallModel)
                .options(
                    selectinload(CallModel.turns),
                    selectinload(CallModel.events),
                    selectinload(CallModel.evaluations).selectinload(AuditEvaluationModel.violations),
                    selectinload(CallModel.evaluations).selectinload(AuditEvaluationModel.invariant_results),
                )
                .where((CallModel.id == call_identifier) | (CallModel.external_call_id == call_identifier))
            )
            if call_model is None:
                raise CallNotFoundError(f"Call '{call_identifier}' not found.")

            existing_eval = next(
                (ev for ev in call_model.evaluations if ev.policy_version_id == policy_version_id),
                None,
            )
            if existing_eval is not None:
                return CallIngestResponse(
                    call_id=call_model.id,
                    external_call_id=call_model.external_call_id,
                    payload_sha256=call_model.payload_sha256,
                    completeness_status=call_model.completeness_status,  # type: ignore[arg-type]
                    is_duplicate=True,
                    evaluation=evaluation_to_dto(existing_eval, call_model.external_call_id),
                )

            normalized = NormalizedCall(
                external_call_id=call_model.external_call_id,
                payload_sha256=call_model.payload_sha256,
                agent_id=call_model.agent_id,
                channel=call_model.channel,
                started_at=call_model.started_at,
                ended_at=call_model.ended_at,
                duration_seconds=call_model.duration_seconds,
                completeness_status=CompletenessStatus(call_model.completeness_status),
                missing_signals=list(call_model.metadata_json.get("missing_signals", [])),
                was_obfuscated=call_model.was_obfuscated,
                turns=[
                    NormalizedTurn(
                        turn_index=t.turn_index,
                        speaker=SpeakerRole(t.speaker),
                        raw_text_hash=t.raw_text_hash,
                        normalized_text=t.normalized_text,
                        timestamp_ms=t.timestamp_ms,
                        asr_confidence=float(t.asr_confidence) if t.asr_confidence is not None else None,
                        was_obfuscated=call_model.was_obfuscated,
                        has_injection=t.has_injection,
                    )
                    for t in call_model.turns
                ],
                events=[
                    NormalizedEvent(
                        event_index=e.event_index,
                        event_type=e.event_type,
                        actor=SpeakerRole(e.actor),
                        timestamp_ms=e.timestamp_ms,
                        payload=e.payload_json,
                    )
                    for e in call_model.events
                ],
                metadata={k: v for k, v in call_model.metadata_json.items() if k != "missing_signals"},
            )

            try:
                findings = self._detector.detect(normalized, compiled_policy)
                invariant_results = self._invariant_engine.verify(normalized, compiled_policy, findings)
                assessment = self._scorer.score(normalized, compiled_policy, findings, invariant_results)
                eval_model = self._persist_evaluation_artifacts(
                    session=session,
                    call_model=call_model,
                    normalized=normalized,
                    compiled_policy=compiled_policy,
                    policy_version_id=policy_version_id,
                    findings=findings,
                    invariant_results=invariant_results,
                    assessment=assessment,
                    actor=actor,
                )
                session.commit()
            except SQLAlchemyError as exc:
                session.rollback()
                raise DatabasePersistenceError(f"Database failure during reprocessing: {exc}") from exc

            return CallIngestResponse(
                call_id=call_model.id,
                external_call_id=call_model.external_call_id,
                payload_sha256=call_model.payload_sha256,
                completeness_status=normalized.completeness_status,
                is_duplicate=False,
                evaluation=evaluation_to_dto(eval_model, call_model.external_call_id),
            )

    def _persist_evaluation_artifacts(
        self,
        *,
        session: Session,
        call_model: CallModel,
        normalized: NormalizedCall,
        compiled_policy: Any,
        policy_version_id: str,
        findings: list[Any],
        invariant_results: list[Any],
        assessment: Any,
        actor: str,
        processing_ms: float = 0.0,
    ) -> AuditEvaluationModel:
        failed_inv_count = sum(1 for r in invariant_results if r.status == InvariantStatus.FAIL)
        eval_model = AuditEvaluationModel(
            call_id=call_model.id,
            policy_version_id=policy_version_id,
            policy_version=compiled_policy.bundle.version,
            risk_score=assessment.risk_score,
            risk_category=assessment.risk_category.value,
            overall_status=assessment.overall_status.value,
            score_breakdown_json={
                **assessment.score_breakdown,
                "explanation": assessment.explanation,
                "recommended_actions": assessment.recommended_actions,
                "processing_ms": processing_ms,
            },
            violation_count=len(findings),
            failed_invariants=failed_inv_count,
            evaluated_at=datetime.now(timezone.utc),
        )
        session.add(eval_model)
        session.flush()

        violation_models: list[PolicyViolationModel] = []
        for f in findings:
            vm = PolicyViolationModel(
                evaluation_id=eval_model.id,
                policy_id=f.policy_id or compiled_policy.bundle.policy_id,
                policy_version=f.policy_version or compiled_policy.bundle.version,
                rule_id=f.rule_id,
                category=f.category.value,
                severity=f.severity.value,
                confidence_status=f.confidence_status.value,
                confidence_score=f.confidence_score,
                turn_index=f.turn_index,
                event_index=f.event_index,
                timestamp_ms=f.timestamp_ms,
                segment_ref=f.segment_ref,
                evidence_redacted=f.evidence_redacted,
                explanation=f.explanation,
                context_summary=f.context_summary,
            )
            session.add(vm)
            violation_models.append(vm)

        for r in invariant_results:
            session.add(
                InvariantResultModel(
                    evaluation_id=eval_model.id,
                    invariant_id=r.invariant_id,
                    invariant_name=r.invariant_name,
                    status=r.status.value,
                    severity=r.severity.value,
                    trigger_turn=r.trigger_turn,
                    trigger_event=r.trigger_event,
                    details_json=r.details,
                )
            )

        session.flush()

        self._alerting.evaluate_and_persist(
            session,
            call_id=call_model.id,
            external_call_id=call_model.external_call_id,
            evaluation_id=eval_model.id,
            policy_version=compiled_policy.bundle.version,
            assessment=assessment,
            invariant_results=invariant_results,
        )

        audit_log = self._audit_log.append(
            session,
            event_type="CALL_AUDITED",
            actor=actor,
            call_id=call_model.id,
            evaluation_id=eval_model.id,
            details={
                "external_call_id": call_model.external_call_id,
                "payload_sha256": call_model.payload_sha256,
                "policy_id": compiled_policy.bundle.policy_id,
                "policy_version": compiled_policy.bundle.version,
                "policy_sha256": compiled_policy.policy_sha256,
                "risk_score": assessment.risk_score,
                "risk_category": assessment.risk_category.value,
                "overall_status": assessment.overall_status.value,
                "violation_count": len(findings),
                "failed_invariants": failed_inv_count,
            },
        )

        # Enforce all 10 runtime system invariants before commit
        self._system_verifier.verify_pre_commit(
            session,
            call_model=call_model,
            normalized=normalized,
            eval_model=eval_model,
            violations=violation_models,
            findings=findings,
            invariant_results=invariant_results,
            audit_log=audit_log,
        )

        session.refresh(eval_model, attribute_names=["violations", "invariant_results"])
        return eval_model

    def quarantine_payload(
        self,
        session: Session,
        *,
        raw_payload: dict[str, Any],
        error_info: dict[str, Any],
        batch_id: str | None = None,
        actor: str = "ingestion-gate",
    ) -> QuarantinedInputModel:
        """Persist a malformed or rejected call payload to the Quarantine DLQ."""
        serialized = json.dumps(raw_payload, sort_keys=True, ensure_ascii=False, default=str)
        raw_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        excerpt = mask_digits_in_text(serialized[:500])
        ext_id = raw_payload.get("external_call_id")
        if not isinstance(ext_id, str):
            ext_id = None

        q_model = QuarantinedInputModel(
            batch_id=batch_id,
            external_call_id=ext_id[:128] if ext_id else None,
            raw_payload_hash=raw_hash,
            raw_excerpt=excerpt,
            error_code=str(error_info.get("error_code", "MALFORMED_PAYLOAD")),
            error_details=error_info,
            quarantined_at=datetime.now(timezone.utc),
        )
        session.add(q_model)
        session.flush()

        self._audit_log.append(
            session,
            event_type="QUARANTINED",
            actor=actor,
            details={
                "quarantine_id": q_model.id,
                "external_call_id": q_model.external_call_id,
                "raw_payload_hash": raw_hash,
                "error_code": q_model.error_code,
            },
        )
        return q_model

    def process_batch(
        self, session: Session, request: BatchIngestRequest, *, actor: str = "api-batch"
    ) -> BatchIngestResponse:
        """Process a batch of raw call payloads in bounded chunks with per-item fault isolation."""
        compiled_policy, _ = self._policy_registry.get(request.policy_version)
        with self._write_lock:
            batch_job = BatchJobModel(
                source_name=request.source_name,
                status=BatchStatus.RUNNING.value,
                total_records=len(request.calls),
                policy_version=compiled_policy.bundle.version,
                started_at=datetime.now(timezone.utc),
            )
            session.add(batch_job)
            session.commit()

        outcomes: list[BatchItemOutcomeDTO] = []
        audited_count = 0
        duplicate_count = 0
        quarantined_count = 0
        conflict_count = 0
        failed_count = 0

        for chunk_start in range(0, len(request.calls), self._batch_chunk_size):
            chunk = request.calls[chunk_start : chunk_start + self._batch_chunk_size]
            for offset, raw_item in enumerate(chunk):
                idx = chunk_start + offset
                if request.policy_version and "policy_version" not in raw_item:
                    raw_item = {**raw_item, "policy_version": request.policy_version}

                validated, err = validate_raw_call_dict(raw_item)
                if validated is None:
                    with self._write_lock:
                        self.quarantine_payload(
                            session,
                            raw_payload=raw_item,
                            error_info=err or {"error_code": "VALIDATION_ERROR"},
                            batch_id=batch_job.id,
                            actor=actor,
                        )
                        session.commit()
                    quarantined_count += 1
                    outcomes.append(
                        BatchItemOutcomeDTO(
                            index=idx,
                            external_call_id=raw_item.get("external_call_id")
                            if isinstance(raw_item.get("external_call_id"), str)
                            else None,
                            status="QUARANTINED",
                            error=str(err.get("error_code") if err else "VALIDATION_ERROR"),
                        )
                    )
                    continue

                try:
                    resp = self.process_single_call(
                        session, validated, batch_id=batch_job.id, actor=actor, commit=True
                    )
                    if resp.is_duplicate:
                        duplicate_count += 1
                        status_label = "DUPLICATE"
                    else:
                        audited_count += 1
                        status_label = "AUDITED"
                    outcomes.append(
                        BatchItemOutcomeDTO(
                            index=idx,
                            external_call_id=resp.external_call_id,
                            status=status_label,
                            call_id=resp.call_id,
                            risk_category=resp.evaluation.risk_category,
                        )
                    )
                except DuplicateCallConflictError as exc:
                    conflict_count += 1
                    outcomes.append(
                        BatchItemOutcomeDTO(
                            index=idx,
                            external_call_id=validated.external_call_id,
                            status="CONFLICT",
                            error=str(exc),
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    session.rollback()
                    failed_count += 1
                    outcomes.append(
                        BatchItemOutcomeDTO(
                            index=idx,
                            external_call_id=validated.external_call_id,
                            status="FAILED",
                            error=str(exc),
                        )
                    )

            with self._write_lock:
                batch_job.processed_count = audited_count
                batch_job.duplicate_count = duplicate_count
                batch_job.quarantined_count = quarantined_count
                session.commit()

        batch_job.status = (
            BatchStatus.FAILED.value if failed_count == len(request.calls) else BatchStatus.COMPLETED.value
        )
        batch_job.completed_at = datetime.now(timezone.utc)
        session.commit()

        return BatchIngestResponse(
            batch_id=batch_job.id,
            source_name=batch_job.source_name,
            policy_version=batch_job.policy_version,
            total_records=batch_job.total_records,
            audited_count=audited_count,
            duplicate_count=duplicate_count,
            quarantined_count=quarantined_count,
            conflict_count=conflict_count,
            failed_count=failed_count,
            outcomes=outcomes,
        )

    def process_batch_stream(
        self,
        session: Session,
        items: Iterable[dict[str, Any]],
        *,
        total_records: int = 0,
        source_name: str = "stream-batch",
        policy_version: str | None = None,
        chunk_size: int = 1000,
        actor: str = "batch-stream",
        on_chunk_done: Callable[[int, float], None] | None = None,
    ) -> dict[str, Any]:
        """High-throughput Core bulk-insert batch processor with prefetch deduplication."""
        compiled_policy, policy_version_id = self._policy_registry.get(policy_version)
        with self._write_lock:
            batch_job = BatchJobModel(
                source_name=source_name,
                status=BatchStatus.RUNNING.value,
                total_records=total_records,
                policy_version=compiled_policy.bundle.version,
                started_at=datetime.now(timezone.utc),
            )
            session.add(batch_job)
            session.commit()
            batch_id = batch_job.id

        audited_count = 0
        duplicate_count = 0
        quarantined_count = 0
        conflict_count = 0
        failed_count = 0
        total_violations = 0
        total_failed_invariants = 0
        per_call_latencies_ms: list[float] = []

        iterator = iter(items)
        while True:
            chunk: list[dict[str, Any]] = []
            for _ in range(chunk_size):
                try:
                    chunk.append(next(iterator))
                except StopIteration:
                    break
            if not chunk:
                break

            validated_entries: list[tuple[int, CallIngestRequest, str]] = []
            malformed_entries: list[tuple[dict[str, Any], dict[str, Any]]] = []

            for raw_item in chunk:
                item_t0 = time.perf_counter()
                if policy_version and "policy_version" not in raw_item:
                    raw_item = {**raw_item, "policy_version": policy_version}
                validated, err = validate_raw_call_dict(raw_item)
                if validated is None:
                    malformed_entries.append((raw_item, err or {"error_code": "VALIDATION_ERROR"}))
                    per_call_latencies_ms.append((time.perf_counter() - item_t0) * 1000.0)
                else:
                    sha = compute_payload_sha256(validated)
                    validated_entries.append((len(per_call_latencies_ms), validated, sha))
                    per_call_latencies_ms.append(0.0)

            ext_ids = list({v.external_call_id for _, v, _ in validated_entries})
            with self._write_lock:
                existing_rows = (
                    session.execute(
                        select(CallModel.external_call_id, CallModel.payload_sha256).where(
                            CallModel.external_call_id.in_(ext_ids)
                        )
                    ).all()
                    if ext_ids
                    else []
                )
                existing_map: dict[str, str] = {eid: psha for eid, psha in existing_rows}
                seen_in_chunk: dict[str, str] = {}
                now = datetime.now(timezone.utc)

                quarantine_rows: list[dict[str, Any]] = []
                call_rows: list[dict[str, Any]] = []
                turn_rows: list[dict[str, Any]] = []
                event_rows: list[dict[str, Any]] = []
                eval_rows: list[dict[str, Any]] = []
                violation_rows: list[dict[str, Any]] = []
                inv_rows: list[dict[str, Any]] = []
                audit_rows: list[dict[str, Any]] = []

                try:
                    for raw_bad, err_info in malformed_entries:
                        serialized = json.dumps(
                            raw_bad, sort_keys=True, ensure_ascii=False, default=str
                        )
                        raw_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
                        excerpt = mask_digits_in_text(serialized[:500])
                        ext_id = raw_bad.get("external_call_id")
                        if not isinstance(ext_id, str):
                            ext_id = None
                        q_id = str(uuid.uuid4())
                        err_code = str(err_info.get("error_code", "MALFORMED_PAYLOAD"))
                        quarantine_rows.append(
                            {
                                "id": q_id,
                                "batch_id": batch_id,
                                "external_call_id": ext_id[:128] if ext_id else None,
                                "raw_payload_hash": raw_hash,
                                "raw_excerpt": excerpt,
                                "error_code": err_code,
                                "error_details": err_info,
                                "quarantined_at": now,
                            }
                        )
                        audit_rows.append(
                            self._audit_log.build_entry_dict(
                                session,
                                event_type="QUARANTINED",
                                actor=actor,
                                details={
                                    "quarantine_id": q_id,
                                    "external_call_id": ext_id[:128] if ext_id else None,
                                    "raw_payload_hash": raw_hash,
                                    "error_code": err_code,
                                },
                            )
                        )
                        quarantined_count += 1

                    for lat_idx, req, payload_sha in validated_entries:
                        t_call_start = time.perf_counter()
                        known_sha = existing_map.get(req.external_call_id) or seen_in_chunk.get(
                            req.external_call_id
                        )
                        if known_sha is not None:
                            if known_sha == payload_sha:
                                duplicate_count += 1
                            else:
                                conflict_count += 1
                            per_call_latencies_ms[lat_idx] = (
                                time.perf_counter() - t_call_start
                            ) * 1000.0
                            continue

                        seen_in_chunk[req.external_call_id] = payload_sha
                        normalized = self._normalizer.normalize(req, payload_sha)
                        findings = self._detector.detect(normalized, compiled_policy)
                        invariant_results = self._invariant_engine.verify(
                            normalized, compiled_policy, findings
                        )
                        assessment = self._scorer.score(
                            normalized, compiled_policy, findings, invariant_results
                        )

                        call_id = _monotonic_uuid()
                        eval_id = _monotonic_uuid()
                        failed_inv_count = sum(
                            1 for r in invariant_results if r.status == InvariantStatus.FAIL
                        )
                        elapsed_ms = round((time.perf_counter() - t_call_start) * 1000.0, 3)

                        call_row = {
                            "id": call_id,
                            "external_call_id": normalized.external_call_id,
                            "payload_sha256": payload_sha,
                            "batch_id": batch_id,
                            "agent_id": normalized.agent_id,
                            "channel": normalized.channel,
                            "started_at": normalized.started_at,
                            "ended_at": normalized.ended_at,
                            "duration_seconds": normalized.duration_seconds,
                            "completeness_status": normalized.completeness_status.value,
                            "was_obfuscated": normalized.was_obfuscated,
                            "metadata_json": {
                                **normalized.metadata,
                                "missing_signals": normalized.missing_signals,
                            },
                            "ingested_at": now,
                        }
                        call_rows.append(call_row)

                        for t in normalized.turns:
                            turn_rows.append(
                                {
                                    "id": _monotonic_uuid(),
                                    "call_id": call_id,
                                    "turn_index": t.turn_index,
                                    "speaker": t.speaker.value,
                                    "raw_text_hash": t.raw_text_hash,
                                    "normalized_text": t.normalized_text,
                                    "timestamp_ms": t.timestamp_ms,
                                    "asr_confidence": t.asr_confidence,
                                    "has_injection": t.has_injection,
                                }
                            )

                        for ev in normalized.events:
                            event_rows.append(
                                {
                                    "id": _monotonic_uuid(),
                                    "call_id": call_id,
                                    "event_index": ev.event_index,
                                    "event_type": ev.event_type,
                                    "actor": ev.actor.value,
                                    "timestamp_ms": ev.timestamp_ms,
                                    "payload_json": ev.payload,
                                }
                            )

                        eval_row = {
                            "id": eval_id,
                            "call_id": call_id,
                            "policy_version_id": policy_version_id,
                            "policy_version": compiled_policy.bundle.version,
                            "risk_score": assessment.risk_score,
                            "risk_category": assessment.risk_category.value,
                            "overall_status": assessment.overall_status.value,
                            "score_breakdown_json": {
                                **assessment.score_breakdown,
                                "explanation": assessment.explanation,
                                "recommended_actions": assessment.recommended_actions,
                                "processing_ms": elapsed_ms,
                            },
                            "violation_count": len(findings),
                            "failed_invariants": failed_inv_count,
                            "evaluated_at": now,
                        }
                        eval_rows.append(eval_row)

                        call_v_rows: list[dict[str, Any]] = []
                        for f in findings:
                            vr = {
                                "id": _monotonic_uuid(),
                                "evaluation_id": eval_id,
                                "policy_id": f.policy_id or compiled_policy.bundle.policy_id,
                                "policy_version": f.policy_version or compiled_policy.bundle.version,
                                "rule_id": f.rule_id,
                                "category": f.category.value,
                                "severity": f.severity.value,
                                "confidence_status": f.confidence_status.value,
                                "confidence_score": f.confidence_score,
                                "turn_index": f.turn_index,
                                "event_index": f.event_index,
                                "timestamp_ms": f.timestamp_ms,
                                "segment_ref": f.segment_ref,
                                "evidence_redacted": f.evidence_redacted,
                                "explanation": f.explanation,
                                "context_summary": f.context_summary,
                            }
                            violation_rows.append(vr)
                            call_v_rows.append(vr)

                        for r in invariant_results:
                            inv_rows.append(
                                {
                                    "id": _monotonic_uuid(),
                                    "evaluation_id": eval_id,
                                    "invariant_id": r.invariant_id,
                                    "invariant_name": r.invariant_name,
                                    "status": r.status.value,
                                    "severity": r.severity.value,
                                    "trigger_turn": r.trigger_turn,
                                    "trigger_event": r.trigger_event,
                                    "details_json": r.details,
                                }
                            )

                        audit_row = self._audit_log.build_entry_dict(
                            session,
                            event_type="CALL_AUDITED",
                            actor=actor,
                            call_id=call_id,
                            evaluation_id=eval_id,
                            details={
                                "external_call_id": normalized.external_call_id,
                                "payload_sha256": payload_sha,
                                "policy_id": compiled_policy.bundle.policy_id,
                                "policy_version": compiled_policy.bundle.version,
                                "risk_score": assessment.risk_score,
                                "risk_category": assessment.risk_category.value,
                                "overall_status": assessment.overall_status.value,
                                "violation_count": len(findings),
                                "failed_invariants": failed_inv_count,
                            },
                        )
                        audit_rows.append(audit_row)

                        self._system_verifier.verify_batch_record_dicts(
                            call_row=call_row,
                            normalized=normalized,
                            eval_row=eval_row,
                            violation_rows=call_v_rows,
                            findings=findings,
                            invariant_results=invariant_results,
                            audit_row=audit_row,
                        )

                        audited_count += 1
                        total_violations += len(findings)
                        total_failed_invariants += failed_inv_count
                        per_call_latencies_ms[lat_idx] = (
                            time.perf_counter() - t_call_start
                        ) * 1000.0

                    if quarantine_rows:
                        session.execute(insert(QuarantinedInputModel), quarantine_rows)
                    if call_rows:
                        session.execute(insert(CallModel), call_rows)
                    if turn_rows:
                        session.execute(insert(CallTurnModel), turn_rows)
                    if event_rows:
                        session.execute(insert(CallEventModel), event_rows)
                    if eval_rows:
                        session.execute(insert(AuditEvaluationModel), eval_rows)
                    if violation_rows:
                        session.execute(insert(PolicyViolationModel), violation_rows)
                    if inv_rows:
                        session.execute(insert(InvariantResultModel), inv_rows)
                    if audit_rows:
                        from app.persistence.models import AuditLogModel

                        session.execute(insert(AuditLogModel), audit_rows)

                    batch_job.processed_count = audited_count
                    batch_job.duplicate_count = duplicate_count
                    batch_job.quarantined_count = quarantined_count
                    session.commit()
                    session.expunge_all()
                    batch_job = session.get(BatchJobModel, batch_id)  # type: ignore[assignment]
                    if on_chunk_done is not None:
                        processed_so_far = (
                            audited_count + duplicate_count + quarantined_count + conflict_count
                        )
                        on_chunk_done(processed_so_far, time.perf_counter())
                except Exception as exc:  # noqa: BLE001
                    session.rollback()
                    self._audit_log.invalidate_cache()
                    failed_count += len(chunk)
                    logger.exception("batch_chunk_failed", extra={"error": str(exc)})

        with self._write_lock:
            batch_job.total_records = (
                audited_count + duplicate_count + quarantined_count + conflict_count + failed_count
            )
            batch_job.status = (
                BatchStatus.COMPLETED.value if failed_count == 0 else BatchStatus.FAILED.value
            )
            batch_job.completed_at = datetime.now(timezone.utc)
            session.commit()

        return {
            "batch_id": batch_id,
            "total_records": batch_job.total_records,
            "audited_count": audited_count,
            "duplicate_count": duplicate_count,
            "quarantined_count": quarantined_count,
            "conflict_count": conflict_count,
            "failed_count": failed_count,
            "total_violations": total_violations,
            "total_failed_invariants": total_failed_invariants,
            "latencies_ms": per_call_latencies_ms,
        }
