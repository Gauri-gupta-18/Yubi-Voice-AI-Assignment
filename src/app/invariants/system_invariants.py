"""Runtime enforcement of the 10 core AI VoiceGuard system invariants (SYS-001..SYS-010)."""

import json
from typing import Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.detection.pii_pci import contains_unredacted_sensitive_data
from app.domain.audit import DetectionFinding, InvariantResult
from app.domain.call import NormalizedCall
from app.domain.enums import FindingConfidence, InvariantStatus, RiskCategory, Severity, ViolationCategory
from app.persistence.models import (
    AuditEvaluationModel,
    AuditLogModel,
    CallModel,
    PolicyViolationModel,
)


class SystemInvariantViolationError(RuntimeError):
    """Raised when a system-level safety or persistence invariant is violated."""

    def __init__(self, invariant_id: str, message: str) -> None:
        self.invariant_id = invariant_id
        super().__init__(f"[{invariant_id}] {message}")


class SystemInvariantVerifier:
    """Explicitly verifies SYS-001..SYS-010 inside the persistence transaction before commit."""

    def verify_batch_record_dicts(
        self,
        *,
        call_row: dict,
        normalized: NormalizedCall,
        eval_row: dict,
        violation_rows: Sequence[dict],
        findings: Sequence[DetectionFinding],
        invariant_results: Sequence[InvariantResult],
        audit_row: dict,
    ) -> None:
        """Zero-ORM-overhead runtime enforcement of SYS-001..SYS-009 on bulk-insert dicts."""
        ext_id = str(call_row.get("external_call_id", ""))
        if not call_row.get("id") or not ext_id.strip():
            raise SystemInvariantViolationError("SYS-001", "Accepted call lacks valid unique call IDs.")
        if audit_row.get("evaluation_id") != eval_row.get("id") or audit_row.get("call_id") != call_row.get("id"):
            raise SystemInvariantViolationError("SYS-003", "Processed call evaluation lacks matching audit row.")

        confirmed_critical = any(
            f.confidence_status == FindingConfidence.CONFIRMED and f.severity == Severity.CRITICAL
            for f in findings
        )
        failed_critical_inv = any(
            r.status == InvariantStatus.FAIL and r.severity == Severity.CRITICAL
            for r in invariant_results
        )
        if (confirmed_critical or failed_critical_inv) and eval_row.get("risk_category") in {
            RiskCategory.LOW.value,
            RiskCategory.MEDIUM.value,
        }:
            raise SystemInvariantViolationError(
                "SYS-004",
                f"Critical violation/invariant was downgraded to {eval_row.get('risk_category')}.",
            )

        inv_001 = next((r for r in invariant_results if r.invariant_id == "INV-001"), None)
        if any(f.category == ViolationCategory.MISSING_CONSENT for f in findings) and inv_001 and inv_001.status == InvariantStatus.PASS:
            raise SystemInvariantViolationError("SYS-005", "Missing consent finding detected while INV-001 reported PASS.")

        for v in violation_rows:
            ev_text = str(v.get("evidence_redacted", ""))
            if contains_unredacted_sensitive_data(ev_text):
                raise SystemInvariantViolationError("SYS-006", f"Unredacted sensitive data in violation {v.get('rule_id')}.")
            has_loc = bool(v.get("segment_ref")) or v.get("turn_index") is not None or v.get("event_index") is not None
            if not v.get("policy_id") or not v.get("policy_version") or not ev_text or not has_loc:
                raise SystemInvariantViolationError("SYS-007", f"Violation {v.get('rule_id')} missing traceable fields.")

        serialized_audit = json.dumps(audit_row.get("details_json", {}), sort_keys=True, ensure_ascii=False, default=str)
        if contains_unredacted_sensitive_data(serialized_audit):
            raise SystemInvariantViolationError("SYS-006", "Unredacted sensitive data in audit row.")

        has_det_fail = any(r.status == InvariantStatus.FAIL for r in invariant_results) or any(
            f.confidence_status == FindingConfidence.CONFIRMED and f.severity in {Severity.HIGH, Severity.CRITICAL}
            for f in findings
        )
        if has_det_fail and eval_row.get("overall_status") == InvariantStatus.PASS.value:
            raise SystemInvariantViolationError("SYS-008", "Deterministic failure overridden to PASS.")
        if normalized.turns == [] and eval_row.get("overall_status") == InvariantStatus.PASS.value:
            raise SystemInvariantViolationError("SYS-009", "Empty transcript call marked PASS.")

    def verify_in_memory(
        self,
        *,
        call_model: CallModel,
        normalized: NormalizedCall,
        eval_model: AuditEvaluationModel,
        violations: Sequence[PolicyViolationModel],
        findings: Sequence[DetectionFinding],
        invariant_results: Sequence[InvariantResult],
        audit_log: AuditLogModel,
    ) -> None:
        """Fast O(1) runtime system invariant check (paired with DB UNIQUE constraints in bulk chunks)."""
        if not call_model.id or not call_model.external_call_id or not call_model.external_call_id.strip():
            raise SystemInvariantViolationError("SYS-001", "Accepted call lacks valid unique call IDs.")
        if audit_log is None or audit_log.evaluation_id != eval_model.id or audit_log.call_id != call_model.id:
            raise SystemInvariantViolationError(
                "SYS-003", "Processed call evaluation lacks a matching hash-chained AuditLogModel."
            )
        confirmed_critical = any(
            f.confidence_status == FindingConfidence.CONFIRMED and f.severity == Severity.CRITICAL
            for f in findings
        )
        failed_critical_inv = any(
            r.status == InvariantStatus.FAIL and r.severity == Severity.CRITICAL
            for r in invariant_results
        )
        if (confirmed_critical or failed_critical_inv) and eval_model.risk_category in {
            RiskCategory.LOW.value,
            RiskCategory.MEDIUM.value,
        }:
            raise SystemInvariantViolationError(
                "SYS-004",
                f"Critical violation/invariant was downgraded to {eval_model.risk_category}.",
            )
        inv_001 = next((r for r in invariant_results if r.invariant_id == "INV-001"), None)
        has_consent_finding = any(f.category == ViolationCategory.MISSING_CONSENT for f in findings)
        if has_consent_finding and inv_001 is not None and inv_001.status == InvariantStatus.PASS:
            raise SystemInvariantViolationError(
                "SYS-005", "Missing consent finding detected while INV-001 reported PASS."
            )
        for v in violations:
            if contains_unredacted_sensitive_data(v.evidence_redacted):
                raise SystemInvariantViolationError(
                    "SYS-006", f"Unredacted sensitive data found in violation {v.rule_id}."
                )
            has_locator = bool(v.segment_ref) or v.turn_index is not None or v.event_index is not None
            if not v.policy_id or not v.policy_version or not v.evidence_redacted or not has_locator:
                raise SystemInvariantViolationError(
                    "SYS-007",
                    f"Violation {v.rule_id} missing traceable evidence, locator, or policy version.",
                )
        serialized_audit = json.dumps(audit_log.details_json, sort_keys=True, ensure_ascii=False, default=str)
        if contains_unredacted_sensitive_data(serialized_audit):
            raise SystemInvariantViolationError(
                "SYS-006", "Unredacted sensitive data found in AuditLogModel.details_json."
            )
        has_deterministic_fail = any(r.status == InvariantStatus.FAIL for r in invariant_results) or any(
            f.confidence_status == FindingConfidence.CONFIRMED
            and f.severity in {Severity.HIGH, Severity.CRITICAL}
            for f in findings
        )
        if has_deterministic_fail and eval_model.overall_status == InvariantStatus.PASS.value:
            raise SystemInvariantViolationError(
                "SYS-008", "Deterministic safety failure was overridden to PASS."
            )
        if normalized.turns == [] and eval_model.overall_status == InvariantStatus.PASS.value:
            raise SystemInvariantViolationError(
                "SYS-009", "Empty transcript call was incorrectly marked PASS."
            )

    def verify_pre_commit(
        self,
        session: Session,
        *,
        call_model: CallModel,
        normalized: NormalizedCall,
        eval_model: AuditEvaluationModel,
        violations: Sequence[PolicyViolationModel],
        findings: Sequence[DetectionFinding],
        invariant_results: Sequence[InvariantResult],
        audit_log: AuditLogModel,
    ) -> None:
        """Validate all runtime system invariants before committing transaction."""
        # SYS-001: Every accepted call must have a unique non-empty call ID.
        if not call_model.id or not call_model.external_call_id or not call_model.external_call_id.strip():
            raise SystemInvariantViolationError("SYS-001", "Accepted call lacks valid unique call IDs.")

        # SYS-002: Duplicate submissions must not create duplicate call records.
        call_count = int(
            session.scalar(
                select(func.count(CallModel.id)).where(
                    CallModel.external_call_id == call_model.external_call_id
                )
            )
            or 0
        )
        if call_count != 1:
            raise SystemInvariantViolationError(
                "SYS-002",
                f"Expected exactly 1 CallModel for '{call_model.external_call_id}', found {call_count}.",
            )

        # SYS-003: Every successfully processed call must have a corresponding audit record.
        if audit_log is None or audit_log.evaluation_id != eval_model.id or audit_log.call_id != call_model.id:
            raise SystemInvariantViolationError(
                "SYS-003", "Processed call evaluation lacks a matching hash-chained AuditLogModel."
            )

        # SYS-004: Critical violations must never be downgraded to LOW or MEDIUM.
        confirmed_critical = any(
            f.confidence_status == FindingConfidence.CONFIRMED and f.severity == Severity.CRITICAL
            for f in findings
        )
        failed_critical_inv = any(
            r.status == InvariantStatus.FAIL and r.severity == Severity.CRITICAL
            for r in invariant_results
        )
        if (confirmed_critical or failed_critical_inv) and eval_model.risk_category in {
            RiskCategory.LOW.value,
            RiskCategory.MEDIUM.value,
        }:
            raise SystemInvariantViolationError(
                "SYS-004",
                f"Critical violation/invariant was downgraded to {eval_model.risk_category}.",
            )

        # SYS-005: Missing mandatory consent must trigger the configured consent policy.
        inv_001 = next((r for r in invariant_results if r.invariant_id == "INV-001"), None)
        has_consent_finding = any(f.category == ViolationCategory.MISSING_CONSENT for f in findings)
        if has_consent_finding and inv_001 is not None and inv_001.status == InvariantStatus.PASS:
            raise SystemInvariantViolationError(
                "SYS-005", "Missing consent finding detected while INV-001 reported PASS."
            )

        # SYS-006: Sensitive information must be redacted from protected logs.
        for v in violations:
            if contains_unredacted_sensitive_data(v.evidence_redacted):
                raise SystemInvariantViolationError(
                    "SYS-006", f"Unredacted sensitive data found in violation {v.rule_id}."
                )
        serialized_audit = json.dumps(audit_log.details_json, sort_keys=True, ensure_ascii=False, default=str)
        if contains_unredacted_sensitive_data(serialized_audit):
            raise SystemInvariantViolationError(
                "SYS-006", "Unredacted sensitive data found in AuditLogModel.details_json."
            )

        # SYS-007: Every violation must retain traceable evidence and policy version.
        for v in violations:
            has_locator = bool(v.segment_ref) or v.turn_index is not None or v.event_index is not None
            if not v.policy_id or not v.policy_version or not v.evidence_redacted or not has_locator:
                raise SystemInvariantViolationError(
                    "SYS-007",
                    f"Violation {v.rule_id} missing traceable evidence, locator, or policy version.",
                )

        # SYS-008: Uncertain AI classifications must never override deterministic safety violations.
        has_deterministic_fail = any(r.status == InvariantStatus.FAIL for r in invariant_results) or any(
            f.confidence_status == FindingConfidence.CONFIRMED
            and f.severity in {Severity.HIGH, Severity.CRITICAL}
            for f in findings
        )
        if has_deterministic_fail and eval_model.overall_status == InvariantStatus.PASS.value:
            raise SystemInvariantViolationError(
                "SYS-008", "Deterministic safety failure was overridden to PASS."
            )

        # SYS-009: Failed processing / incomplete indeterminate states must not appear as PASS.
        if normalized.turns == [] and eval_model.overall_status == InvariantStatus.PASS.value:
            raise SystemInvariantViolationError(
                "SYS-009", "Empty transcript call was incorrectly marked PASS."
            )

        # SYS-010: Reprocessing must not create duplicate final audit records.
        eval_count = int(
            session.scalar(
                select(func.count(AuditEvaluationModel.id)).where(
                    AuditEvaluationModel.call_id == call_model.id,
                    AuditEvaluationModel.policy_version_id == eval_model.policy_version_id,
                )
            )
            or 0
        )
        if eval_count != 1:
            raise SystemInvariantViolationError(
                "SYS-010",
                f"Duplicate AuditEvaluationModel rows ({eval_count}) for call={call_model.id}, policy={eval_model.policy_version_id}.",
            )
        audit_count = int(
            session.scalar(
                select(func.count(AuditLogModel.seq_no)).where(
                    AuditLogModel.call_id == call_model.id,
                    AuditLogModel.evaluation_id == eval_model.id,
                    AuditLogModel.event_type == "CALL_AUDITED",
                )
            )
            or 0
        )
        if audit_count != 1:
            raise SystemInvariantViolationError(
                "SYS-010",
                f"Duplicate CALL_AUDITED logs ({audit_count}) for evaluation={eval_model.id}.",
            )

