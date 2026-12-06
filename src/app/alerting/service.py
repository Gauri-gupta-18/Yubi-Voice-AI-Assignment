"""Deterministic, deduplicated alerting service for critical safety breaches."""

from datetime import datetime, timezone
import hashlib
import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.audit import InvariantResult, RiskAssessment
from app.domain.enums import InvariantStatus, RiskCategory
from app.persistence.models import AlertModel

logger = logging.getLogger("voiceguard.alerting")


class AlertingService:
    """Evaluates risk assessments and invariant breaches to emit deduplicated alerts."""

    def __init__(self, alert_categories: tuple[str, ...] = ("HIGH", "CRITICAL")) -> None:
        self._alert_categories = set(alert_categories)

    def evaluate_and_persist(
        self,
        session: Session,
        *,
        call_id: str,
        external_call_id: str,
        evaluation_id: str,
        policy_version: str,
        assessment: RiskAssessment,
        invariant_results: list[InvariantResult],
    ) -> AlertModel | None:
        """Create an idempotent alert if risk category or critical invariant breach qualifies."""
        failed_invs = [inv for inv in invariant_results if inv.status == InvariantStatus.FAIL]
        should_alert = assessment.risk_category.value in self._alert_categories or bool(failed_invs)
        if not should_alert:
            return None

        primary_rule = failed_invs[0].invariant_id if failed_invs else f"RISK-{assessment.risk_category.value}"
        dedup_material = f"{call_id}|{primary_rule}|{policy_version}"
        dedup_key = hashlib.sha256(dedup_material.encode("utf-8")).hexdigest()

        existing = session.scalar(select(AlertModel).where(AlertModel.dedup_key == dedup_key))
        if existing is not None:
            return existing

        severity = (
            "CRITICAL"
            if assessment.risk_category == RiskCategory.CRITICAL
            else assessment.risk_category.value
        )
        title = (
            f"{severity} safety breach on call {external_call_id}: "
            f"{primary_rule} (score={assessment.risk_score})"
        )
        now = datetime.now(timezone.utc)
        alert = AlertModel(
            evaluation_id=evaluation_id,
            call_id=call_id,
            dedup_key=dedup_key,
            severity=severity,
            rule_id=primary_rule,
            title=title,
            status="OPEN",
            created_at=now,
            updated_at=now,
        )
        session.add(alert)
        session.flush()
        logger.warning(
            "safety_alert_triggered",
            extra={
                "alert_id": alert.id,
                "call_id": call_id,
                "external_call_id": external_call_id,
                "severity": severity,
                "rule_id": primary_rule,
                "risk_score": assessment.risk_score,
            },
        )
        return alert

