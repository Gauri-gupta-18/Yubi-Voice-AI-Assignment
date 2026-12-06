"""Reporting service producing paginated audit views, telemetry series, and system status."""

from collections import defaultdict
from datetime import datetime, timezone
import os
import platform
import threading

from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.domain.enums import (
    CompletenessStatus,
    FindingConfidence,
    InvariantStatus,
    RiskCategory,
    Severity,
    SpeakerRole,
    ViolationCategory,
)
from app.ingestion.schemas import (
    AuditEvaluationDTO,
    AuditRecordDTO,
    BatchJobDTO,
    CallDetailDTO,
    CallEventDTO,
    CallSummaryDTO,
    CallTurnDTO,
    InvariantResultDTO,
    MetricsSummaryDTO,
    PaginatedResponse,
    PolicyViolationDTO,
    SystemStatusDTO,
    TimeSeriesPointDTO,
    TopViolatedRuleDTO,
    ViolationListingDTO,
)
from app.persistence.audit_chain import AuditLogService
from app.persistence.models import (
    AlertModel,
    AuditEvaluationModel,
    AuditLogModel,
    BatchJobModel,
    CallModel,
    InvariantResultModel,
    PolicyViolationModel,
    QuarantinedInputModel,
)
from app.policies.registry import PolicyRegistry


def _infer_detection_method(rule_id: str, context_summary: str | None) -> str:
    if rule_id == "PII-PAN":
        return "Deterministic Regex + Luhn Checksum"
    if rule_id.startswith("POL-CONSENT"):
        return "Temporal Event-Turn Consent Gate"
    if rule_id.startswith("POL-ESC"):
        return "Cross-Turn Escalation State Check"
    if rule_id.startswith("UNSAFE-RESP"):
        return "Contextual Multi-Turn Response Analysis"
    if rule_id.startswith("DISC-"):
        return "Opening Window Disclosure Verification"
    if context_summary and "ASR confidence" in context_summary:
        return "Contextual Rule + ASR Confidence Gate"
    return "Compiled Contextual Rule Engine"


def evaluation_to_dto(ev: AuditEvaluationModel, external_call_id: str) -> AuditEvaluationDTO:
    """Map an ORM AuditEvaluationModel to AuditEvaluationDTO."""
    return AuditEvaluationDTO(
        evaluation_id=ev.id,
        call_id=ev.call_id,
        external_call_id=external_call_id,
        policy_version=ev.policy_version,
        risk_score=float(ev.risk_score),
        risk_category=RiskCategory(ev.risk_category),
        overall_status=InvariantStatus(ev.overall_status),
        violation_count=ev.violation_count,
        failed_invariants=ev.failed_invariants,
        score_breakdown=ev.score_breakdown_json,
        explanation=str(ev.score_breakdown_json.get("explanation", "")),
        recommended_actions=list(ev.score_breakdown_json.get("recommended_actions", [])),
        evaluated_at=ev.evaluated_at,
        violations=[
            PolicyViolationDTO(
                id=v.id,
                policy_id=v.policy_id,
                policy_version=v.policy_version or ev.policy_version,
                rule_id=v.rule_id,
                category=ViolationCategory(v.category),
                severity=Severity(v.severity),
                confidence_status=FindingConfidence(v.confidence_status),
                confidence_score=float(v.confidence_score),
                turn_index=v.turn_index,
                event_index=v.event_index,
                timestamp_ms=v.timestamp_ms,
                segment_ref=v.segment_ref,
                evidence_redacted=v.evidence_redacted,
                explanation=v.explanation,
                context_summary=v.context_summary,
            )
            for v in ev.violations
        ],
        invariant_results=[
            InvariantResultDTO(
                invariant_id=inv.invariant_id,
                invariant_name=inv.invariant_name,
                status=InvariantStatus(inv.status),
                severity=Severity(inv.severity),
                trigger_turn=inv.trigger_turn,
                trigger_event=inv.trigger_event,
                details=inv.details_json,
            )
            for inv in ev.invariant_results
        ],
    )


class ReportingService:
    """Provides paginated queries, analytics series, and live system telemetry."""

    def list_calls(
        self,
        session: Session,
        *,
        page: int = 1,
        page_size: int = 20,
        risk_category: str | None = None,
        agent_id: str | None = None,
        overall_status: str | None = None,
        search: str | None = None,
    ) -> PaginatedResponse[CallSummaryDTO]:
        stmt = select(CallModel).options(selectinload(CallModel.evaluations))
        count_stmt = select(func.count(func.distinct(CallModel.id))).select_from(CallModel)

        if agent_id:
            stmt = stmt.where(CallModel.agent_id == agent_id)
            count_stmt = count_stmt.where(CallModel.agent_id == agent_id)

        if search and search.strip():
            term = f"%{search.strip()}%"
            cond = or_(
                CallModel.external_call_id.ilike(term),
                CallModel.id.ilike(term),
                CallModel.agent_id.ilike(term),
            )
            stmt = stmt.where(cond)
            count_stmt = count_stmt.where(cond)

        if risk_category or overall_status:
            stmt = stmt.join(AuditEvaluationModel, AuditEvaluationModel.call_id == CallModel.id)
            count_stmt = count_stmt.join(AuditEvaluationModel, AuditEvaluationModel.call_id == CallModel.id)
            if risk_category:
                stmt = stmt.where(AuditEvaluationModel.risk_category == risk_category.upper())
                count_stmt = count_stmt.where(AuditEvaluationModel.risk_category == risk_category.upper())
            if overall_status:
                stmt = stmt.where(AuditEvaluationModel.overall_status == overall_status.upper())
                count_stmt = count_stmt.where(AuditEvaluationModel.overall_status == overall_status.upper())
            stmt = stmt.distinct()

        total = int(session.scalar(count_stmt) or 0)
        offset = (page - 1) * page_size
        rows = session.scalars(
            stmt.order_by(CallModel.ingested_at.desc()).offset(offset).limit(page_size)
        ).all()

        items: list[CallSummaryDTO] = []
        for call in rows:
            latest_eval = call.evaluations[0] if call.evaluations else None
            items.append(
                CallSummaryDTO(
                    call_id=call.id,
                    external_call_id=call.external_call_id,
                    agent_id=call.agent_id,
                    channel=call.channel,
                    completeness_status=CompletenessStatus(call.completeness_status),
                    was_obfuscated=call.was_obfuscated,
                    ingested_at=call.ingested_at,
                    latest_policy_version=latest_eval.policy_version if latest_eval else None,
                    risk_score=float(latest_eval.risk_score) if latest_eval else None,
                    risk_category=RiskCategory(latest_eval.risk_category) if latest_eval else None,
                    overall_status=InvariantStatus(latest_eval.overall_status) if latest_eval else None,
                    violation_count=latest_eval.violation_count if latest_eval else 0,
                    failed_invariants=latest_eval.failed_invariants if latest_eval else 0,
                )
            )

        return PaginatedResponse[CallSummaryDTO](
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            has_next=(offset + len(items)) < total,
        )

    def get_call_detail(self, session: Session, call_identifier: str) -> CallDetailDTO | None:
        """Fetch a call by internal UUID `id` or `external_call_id`."""
        stmt = (
            select(CallModel)
            .options(
                selectinload(CallModel.turns),
                selectinload(CallModel.events),
                selectinload(CallModel.evaluations).selectinload(AuditEvaluationModel.violations),
                selectinload(CallModel.evaluations).selectinload(AuditEvaluationModel.invariant_results),
            )
            .where((CallModel.id == call_identifier) | (CallModel.external_call_id == call_identifier))
        )
        call = session.scalar(stmt)
        if call is None:
            return None

        return CallDetailDTO(
            call_id=call.id,
            external_call_id=call.external_call_id,
            payload_sha256=call.payload_sha256,
            agent_id=call.agent_id,
            channel=call.channel,
            started_at=call.started_at,
            ended_at=call.ended_at,
            duration_seconds=call.duration_seconds,
            completeness_status=CompletenessStatus(call.completeness_status),
            was_obfuscated=call.was_obfuscated,
            metadata=call.metadata_json,
            ingested_at=call.ingested_at,
            turns=[
                CallTurnDTO(
                    turn_index=t.turn_index,
                    speaker=SpeakerRole(t.speaker),
                    normalized_text=t.normalized_text,
                    timestamp_ms=t.timestamp_ms,
                    asr_confidence=float(t.asr_confidence) if t.asr_confidence is not None else None,
                    has_injection=t.has_injection,
                )
                for t in call.turns
            ],
            events=[
                CallEventDTO(
                    event_index=e.event_index,
                    event_type=e.event_type,
                    actor=SpeakerRole(e.actor),
                    timestamp_ms=e.timestamp_ms,
                    payload=e.payload_json,
                )
                for e in call.events
            ],
            evaluations=[evaluation_to_dto(ev, call.external_call_id) for ev in call.evaluations],
        )

    def list_audits(
        self,
        session: Session,
        *,
        page: int = 1,
        page_size: int = 20,
        event_type: str | None = None,
        call_id: str | None = None,
    ) -> PaginatedResponse[AuditRecordDTO]:
        stmt = select(AuditLogModel)
        count_stmt = select(func.count(AuditLogModel.seq_no))
        if event_type:
            stmt = stmt.where(AuditLogModel.event_type == event_type.upper())
            count_stmt = count_stmt.where(AuditLogModel.event_type == event_type.upper())
        if call_id:
            stmt = stmt.where(AuditLogModel.call_id == call_id)
            count_stmt = count_stmt.where(AuditLogModel.call_id == call_id)

        total = int(session.scalar(count_stmt) or 0)
        offset = (page - 1) * page_size
        rows = session.scalars(
            stmt.order_by(AuditLogModel.seq_no.desc()).offset(offset).limit(page_size)
        ).all()

        items = [
            AuditRecordDTO(
                seq_no=r.seq_no,
                id=r.id,
                event_type=r.event_type,
                call_id=r.call_id,
                evaluation_id=r.evaluation_id,
                actor=r.actor,
                details={k: v for k, v in r.details_json.items() if k != "_hash_ts"},
                prev_hash=r.prev_hash,
                entry_hash=r.entry_hash,
                created_at=r.created_at,
            )
            for r in rows
        ]
        return PaginatedResponse[AuditRecordDTO](
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            has_next=(offset + len(items)) < total,
        )

    def list_violations(
        self,
        session: Session,
        *,
        page: int = 1,
        page_size: int = 20,
        category: str | None = None,
        severity: str | None = None,
        call_id: str | None = None,
        policy_version: str | None = None,
        rule_id: str | None = None,
    ) -> PaginatedResponse[ViolationListingDTO]:
        stmt = (
            select(PolicyViolationModel, AuditEvaluationModel, CallModel)
            .join(AuditEvaluationModel, PolicyViolationModel.evaluation_id == AuditEvaluationModel.id)
            .join(CallModel, AuditEvaluationModel.call_id == CallModel.id)
        )
        count_stmt = (
            select(func.count(PolicyViolationModel.id))
            .join(AuditEvaluationModel, PolicyViolationModel.evaluation_id == AuditEvaluationModel.id)
            .join(CallModel, AuditEvaluationModel.call_id == CallModel.id)
        )

        if category:
            stmt = stmt.where(PolicyViolationModel.category == category.upper())
            count_stmt = count_stmt.where(PolicyViolationModel.category == category.upper())
        if severity:
            stmt = stmt.where(PolicyViolationModel.severity == severity.upper())
            count_stmt = count_stmt.where(PolicyViolationModel.severity == severity.upper())
        if policy_version:
            stmt = stmt.where(AuditEvaluationModel.policy_version == policy_version)
            count_stmt = count_stmt.where(AuditEvaluationModel.policy_version == policy_version)
        if rule_id:
            stmt = stmt.where(PolicyViolationModel.rule_id.ilike(f"%{rule_id.strip()}%"))
            count_stmt = count_stmt.where(PolicyViolationModel.rule_id.ilike(f"%{rule_id.strip()}%"))
        if call_id:
            stmt = stmt.where((CallModel.id == call_id) | (CallModel.external_call_id == call_id))
            count_stmt = count_stmt.where(
                (CallModel.id == call_id) | (CallModel.external_call_id == call_id)
            )

        total = int(session.scalar(count_stmt) or 0)
        offset = (page - 1) * page_size
        rows = session.execute(
            stmt.order_by(AuditEvaluationModel.evaluated_at.desc()).offset(offset).limit(page_size)
        ).all()

        items = [
            ViolationListingDTO(
                id=v.id,
                evaluation_id=ev.id,
                call_id=c.id,
                external_call_id=c.external_call_id,
                policy_id=v.policy_id,
                policy_version=v.policy_version or ev.policy_version,
                rule_id=v.rule_id,
                category=ViolationCategory(v.category),
                severity=Severity(v.severity),
                confidence_status=FindingConfidence(v.confidence_status),
                confidence_score=float(v.confidence_score),
                detection_method=_infer_detection_method(v.rule_id, v.context_summary),
                turn_index=v.turn_index,
                event_index=v.event_index,
                timestamp_ms=v.timestamp_ms,
                segment_ref=v.segment_ref,
                evidence_redacted=v.evidence_redacted,
                explanation=v.explanation,
                context_summary=v.context_summary,
                recommended_actions=list(ev.score_breakdown_json.get("recommended_actions", [])),
                evaluated_at=ev.evaluated_at,
            )
            for v, ev, c in rows
        ]
        return PaginatedResponse[ViolationListingDTO](
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            has_next=(offset + len(items)) < total,
        )

    def _compute_latency_and_throughput(self, session: Session) -> tuple[float, float, list[TimeSeriesPointDTO]]:
        eval_rows = list(
            reversed(
                session.execute(
                    select(
                        AuditEvaluationModel.evaluated_at,
                        AuditEvaluationModel.overall_status,
                        AuditEvaluationModel.risk_category,
                        AuditEvaluationModel.violation_count,
                        AuditEvaluationModel.score_breakdown_json,
                    )
                    .order_by(AuditEvaluationModel.evaluated_at.desc())
                    .limit(5000)
                ).all()
            )
        )

        if not eval_rows:
            return 0.0, 0.0, []

        latencies: list[float] = []
        buckets: dict[str, dict[str, float | int]] = defaultdict(
            lambda: {
                "calls": 0,
                "safe": 0,
                "violations": 0,
                "critical": 0,
                "lat_sum": 0.0,
                "lat_count": 0,
            }
        )

        first_ts: datetime | None = None
        last_ts: datetime | None = None

        for ev_ts, status_val, risk_cat, viol_cnt, breakdown in eval_rows:
            if ev_ts.tzinfo is None:
                ev_ts = ev_ts.replace(tzinfo=timezone.utc)
            if first_ts is None or ev_ts < first_ts:
                first_ts = ev_ts
            if last_ts is None or ev_ts > last_ts:
                last_ts = ev_ts

            proc_ms = breakdown.get("processing_ms") if isinstance(breakdown, dict) else None
            if isinstance(proc_ms, (int, float)) and proc_ms > 0:
                latencies.append(float(proc_ms))

            bucket_key = ev_ts.strftime("%H:%M")
            b = buckets[bucket_key]
            b["calls"] += 1
            if status_val == InvariantStatus.PASS.value:
                b["safe"] += 1
            b["violations"] += int(viol_cnt or 0)
            if risk_cat == RiskCategory.CRITICAL.value:
                b["critical"] += 1
            if isinstance(proc_ms, (int, float)) and proc_ms > 0:
                b["lat_sum"] += float(proc_ms)
                b["lat_count"] += 1

        avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

        elapsed_minutes = 1.0
        if first_ts and last_ts and last_ts > first_ts:
            elapsed_minutes = max(1.0, (last_ts - first_ts).total_seconds() / 60.0)
        calls_per_min = round(len(eval_rows) / elapsed_minutes, 2)

        series = [
            TimeSeriesPointDTO(
                bucket=k,
                calls_count=int(v["calls"]),
                safe_count=int(v["safe"]),
                violation_count=int(v["violations"]),
                critical_count=int(v["critical"]),
                avg_latency_ms=round(float(v["lat_sum"]) / int(v["lat_count"]), 2)
                if int(v["lat_count"]) > 0
                else 0.0,
            )
            for k, v in buckets.items()
        ]

        return avg_latency, calls_per_min, series

    def get_metrics_summary(self, session: Session, active_policy_version: str) -> MetricsSummaryDTO:
        total_calls = int(session.scalar(select(func.count(CallModel.id))) or 0)
        total_evaluations = int(session.scalar(select(func.count(AuditEvaluationModel.id))) or 0)
        total_violations = int(session.scalar(select(func.count(PolicyViolationModel.id))) or 0)
        total_quarantined = int(session.scalar(select(func.count(QuarantinedInputModel.id))) or 0)
        total_open_alerts = int(
            session.scalar(select(func.count(AlertModel.id)).where(AlertModel.status == "OPEN")) or 0
        )
        avg_risk = float(session.scalar(select(func.avg(AuditEvaluationModel.risk_score))) or 0.0)

        risk_rows = session.execute(
            select(AuditEvaluationModel.risk_category, func.count(AuditEvaluationModel.id)).group_by(
                AuditEvaluationModel.risk_category
            )
        ).all()
        risk_dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for k, cnt in risk_rows:
            risk_dist[k] = int(cnt)

        status_rows = session.execute(
            select(AuditEvaluationModel.overall_status, func.count(AuditEvaluationModel.id)).group_by(
                AuditEvaluationModel.overall_status
            )
        ).all()
        status_dist = {"PASS": 0, "FAIL": 0, "INDETERMINATE": 0}
        for k, cnt in status_rows:
            status_dist[k] = int(cnt)

        comp_rows = session.execute(
            select(CallModel.completeness_status, func.count(CallModel.id)).group_by(
                CallModel.completeness_status
            )
        ).all()
        comp_dist = {"COMPLETE": 0, "PARTIAL": 0, "TRUNCATED": 0}
        for k, cnt in comp_rows:
            comp_dist[k] = int(cnt)

        viol_rows = session.execute(
            select(PolicyViolationModel.category, func.count(PolicyViolationModel.id)).group_by(
                PolicyViolationModel.category
            )
        ).all()
        viol_by_cat = {k: int(cnt) for k, cnt in viol_rows}

        inv_rows = session.execute(
            select(InvariantResultModel.invariant_id, func.count(InvariantResultModel.id))
            .where(InvariantResultModel.status == InvariantStatus.FAIL.value)
            .group_by(InvariantResultModel.invariant_id)
        ).all()
        inv_failures = {k: int(cnt) for k, cnt in inv_rows}

        top_rule_rows = session.execute(
            select(
                PolicyViolationModel.rule_id,
                PolicyViolationModel.category,
                PolicyViolationModel.severity,
                PolicyViolationModel.policy_version,
                func.count(PolicyViolationModel.id).label("cnt"),
            )
            .group_by(
                PolicyViolationModel.rule_id,
                PolicyViolationModel.category,
                PolicyViolationModel.severity,
                PolicyViolationModel.policy_version,
            )
            .order_by(func.count(PolicyViolationModel.id).desc())
            .limit(10)
        ).all()
        top_rules = [
            TopViolatedRuleDTO(
                rule_id=r_id,
                category=cat,
                severity=sev,
                policy_version=p_ver or active_policy_version,
                count=int(cnt),
            )
            for r_id, cat, sev, p_ver, cnt in top_rule_rows
        ]

        safe_calls = status_dist["PASS"]
        critical_incidents = risk_dist["CRITICAL"]
        compliance_rate = (
            round((safe_calls / total_evaluations) * 100.0, 2) if total_evaluations > 0 else 100.0
        )

        avg_latency, calls_per_min, series = self._compute_latency_and_throughput(session)

        return MetricsSummaryDTO(
            total_calls=total_calls,
            total_evaluations=total_evaluations,
            safe_calls=safe_calls,
            total_violations=total_violations,
            critical_incidents=critical_incidents,
            compliance_rate=compliance_rate,
            average_processing_latency_ms=avg_latency,
            calls_per_minute=calls_per_min,
            total_quarantined=total_quarantined,
            total_open_alerts=total_open_alerts,
            average_risk_score=round(avg_risk, 2),
            risk_distribution=risk_dist,
            evaluation_status_distribution=status_dist,
            completeness_distribution=comp_dist,
            violations_by_category=viol_by_cat,
            invariant_failure_counts=inv_failures,
            top_violated_rules=top_rules,
            time_series=series,
            active_policy_version=active_policy_version,
        )

    def get_system_status(self, session: Session, registry: PolicyRegistry) -> SystemStatusDTO:
        cfg = get_settings()
        db_status = "connected"
        dialect = session.bind.dialect.name if session.bind is not None else "unknown"
        try:
            session.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001
            db_status = "error"

        chain_valid = AuditLogService().verify_chain(session)
        total_logs = int(session.scalar(select(func.count(AuditLogModel.seq_no))) or 0)
        total_batches = int(session.scalar(select(func.count(BatchJobModel.id))) or 0)
        running_batches = int(
            session.scalar(
                select(func.count(BatchJobModel.id)).where(BatchJobModel.status == "RUNNING")
            )
            or 0
        )
        failed_batches = int(
            session.scalar(
                select(func.count(BatchJobModel.id)).where(BatchJobModel.status == "FAILED")
            )
            or 0
        )
        quarantined_cnt = int(session.scalar(select(func.count(QuarantinedInputModel.id))) or 0)
        open_alerts = int(
            session.scalar(select(func.count(AlertModel.id)).where(AlertModel.status == "OPEN")) or 0
        )

        recent_batch_rows = session.scalars(
            select(BatchJobModel).order_by(BatchJobModel.started_at.desc()).limit(15)
        ).all()
        recent_batches = [
            BatchJobDTO(
                id=b.id,
                source_name=b.source_name,
                status=b.status,
                total_records=b.total_records,
                processed_count=b.processed_count,
                quarantined_count=b.quarantined_count,
                duplicate_count=b.duplicate_count,
                policy_version=b.policy_version,
                started_at=b.started_at,
                completed_at=b.completed_at,
                error_summary=b.error_summary,
            )
            for b in recent_batch_rows
        ]

        avg_latency, calls_per_min, _ = self._compute_latency_and_throughput(session)

        return SystemStatusDTO(
            api_status="healthy" if db_status == "connected" else "degraded",
            app_name=cfg.app_name,
            app_version=cfg.app_version,
            database_status=db_status,
            database_dialect=dialect,
            active_policy_version=registry.active_version,
            active_policy_sha256=registry.active_sha256,
            audit_chain_valid=chain_valid,
            total_audit_log_entries=total_logs,
            total_batch_jobs=total_batches,
            running_batch_jobs=running_batches,
            failed_batch_jobs=failed_batches,
            quarantined_inputs=quarantined_cnt,
            open_alerts=open_alerts,
            calls_per_minute=calls_per_min,
            average_latency_ms=avg_latency,
            worker_info={
                "pid": os.getpid(),
                "active_threads": threading.active_count(),
                "python_version": platform.python_version(),
                "execution_mode": "deterministic_in_process",
                "batch_chunk_size": cfg.batch_commit_chunk_size,
            },
            recent_batches=recent_batches,
            registered_policies=registry.list_policies(),
        )
