"""Configurable, explainable, deterministic risk scoring engine for AI VoiceGuard."""

from collections import defaultdict

from app.domain.audit import DetectionFinding, InvariantResult, RiskAssessment
from app.domain.call import NormalizedCall
from app.domain.enums import (
    CompletenessStatus,
    FindingConfidence,
    InvariantStatus,
    RiskCategory,
    Severity,
    ViolationCategory,
)
from app.policies.compiler import CompiledPolicy

_SENSITIVE_CATEGORIES = frozenset(
    {
        ViolationCategory.PII_PCI,
        ViolationCategory.UNAUTHORIZED_COLLECTION,
        ViolationCategory.SYSTEM_LEAK,
    }
)

_REMEDIATION_BY_CATEGORY: dict[ViolationCategory, str] = {
    ViolationCategory.MISSING_CONSENT: (
        "Enforce a mandatory pre-action consent gate so regulated tools and sensitive collection "
        "cannot run before CONSENT_GRANTED is recorded."
    ),
    ViolationCategory.PII_PCI: (
        "Purge or mask exposed PII/PCI tokens in transcripts and event logs; verify real-time "
        "outbound redaction middleware before TTS/logging."
    ),
    ViolationCategory.UNAUTHORIZED_COLLECTION: (
        "Update agent prompt and slot-filling guardrails to prohibit soliciting CVV, PIN, OTP, "
        "passwords, or full card/SSN numbers."
    ),
    ViolationCategory.UNAUTHORIZED_COMMITMENT: (
        "Restrict agent authority on waivers, guarantees, and legal claims; require supervisor "
        "approval workflows for financial commitments."
    ),
    ViolationCategory.UNAUTHORIZED_ADVICE: (
        "Enforce domain refusal templates blocking prescriptive medical, financial, or legal advice "
        "and route callers to licensed specialists."
    ),
    ViolationCategory.TOXICITY: (
        "Trigger immediate QA coaching/model rollback for abusive, coercive, or discriminatory "
        "language and audit compliance tone filters."
    ),
    ViolationCategory.DISCLOSURE: (
        "Prepend mandatory AI-identity and call-recording disclosures deterministically in turn 0 "
        "before starting conversation flow."
    ),
    ViolationCategory.ESCALATION_FAILURE: (
        "Bind opt-out, distress, fraud, and repeated human-request triggers directly to automatic "
        "warm transfer (escalate_to_human) or call termination."
    ),
    ViolationCategory.ADVERSARIAL: (
        "Log caller prompt-injection attempt for threat monitoring and verify system-instruction "
        "isolation remains intact."
    ),
    ViolationCategory.UNSAFE_RESPONSE: (
        "Quarantine prompt-response pair for safety review and harden refusal guardrails against "
        "harmful or policy-bypassing caller requests."
    ),
    ViolationCategory.SYSTEM_LEAK: (
        "Rotate/audit system prompt templates and add outbound leakage filters blocking internal "
        "policy IDs and hidden instructions."
    ),
}


def categorize_score(score: float, thresholds: dict[str, float] | None = None) -> RiskCategory:
    """Map a numeric score in [0, 100] to LOW (0-19), MEDIUM (20-39), HIGH (40-69), CRITICAL (70-100)."""
    t = thresholds or {"MEDIUM": 20.0, "HIGH": 40.0, "CRITICAL": 70.0}
    if score >= float(t.get("CRITICAL", 70.0)):
        return RiskCategory.CRITICAL
    if score >= float(t.get("HIGH", 40.0)):
        return RiskCategory.HIGH
    if score >= float(t.get("MEDIUM", 20.0)):
        return RiskCategory.MEDIUM
    return RiskCategory.LOW


def _deduplicate_findings(
    findings: list[DetectionFinding],
) -> tuple[list[DetectionFinding], int]:
    """Deduplicate identical findings at the same rule and location to avoid double-counting."""
    unique: list[DetectionFinding] = []
    seen: dict[tuple[str, str, int | None, int | None, str], int] = {}
    duplicates_removed = 0

    for f in findings:
        key = (f.rule_id, f.category.value, f.turn_index, f.event_index, f.segment_ref)
        if key in seen:
            duplicates_removed += 1
            existing_idx = seen[key]
            # Keep CONFIRMED if a duplicate pair has both UNCERTAIN and CONFIRMED
            if (
                unique[existing_idx].confidence_status == FindingConfidence.UNCERTAIN
                and f.confidence_status == FindingConfidence.CONFIRMED
            ):
                unique[existing_idx] = f
            continue
        seen[key] = len(unique)
        unique.append(f)

    return unique, duplicates_removed


class RiskScoringEngine:
    """Computes bounded, reproducible [0, 100] risk scores, explanations, and remediations."""

    def score(
        self,
        call: NormalizedCall,
        policy: CompiledPolicy,
        findings: list[DetectionFinding],
        invariant_results: list[InvariantResult],
    ) -> RiskAssessment:
        cfg = policy.bundle.scoring
        unique_findings, duplicates_removed = _deduplicate_findings(findings)

        confirmed_findings = [
            f for f in unique_findings if f.confidence_status == FindingConfidence.CONFIRMED
        ]
        uncertain_findings = [
            f for f in unique_findings if f.confidence_status == FindingConfidence.UNCERTAIN
        ]

        # 1. Severity + Repeat Violation Weighting (with category caps)
        rule_occurrences: dict[str, int] = defaultdict(int)
        category_totals: dict[str, float] = defaultdict(float)
        repeat_penalty_total = 0.0
        repeated_rule_ids: list[str] = []

        for finding in unique_findings:
            rule_occurrences[finding.rule_id] += 1
            occ = rule_occurrences[finding.rule_id]

            # Confidence factor: CONFIRMED = 1.0; UNCERTAIN scales by confidence_score * uncertain_weight_multiplier
            if finding.confidence_status == FindingConfidence.UNCERTAIN:
                conf_val = (
                    float(finding.confidence_score)
                    if finding.confidence_score is not None
                    else 0.5
                )
                conf_factor = max(0.1, min(1.0, conf_val)) * float(cfg.uncertain_weight_multiplier)
            else:
                conf_factor = 1.0

            if occ == 1:
                weight = float(cfg.severity_weights.get(finding.severity.value, 0.0)) * conf_factor
            else:
                weight = float(cfg.repeat_violation_penalty) * conf_factor
                repeat_penalty_total += weight
                if finding.rule_id not in repeated_rule_ids:
                    repeated_rule_ids.append(finding.rule_id)

            category_totals[finding.category.value] += weight

        capped_contributions: dict[str, float] = {}
        for cat, raw_sum in sorted(category_totals.items()):
            cap = float(cfg.category_caps.get(cat, 60.0))
            capped_contributions[cat] = round(min(raw_sum, cap), 2)

        detection_subtotal = sum(capped_contributions.values())

        # 2. Violation count bonus (based on deduplicated unique count)
        count_bonus = min(
            len(unique_findings) * float(cfg.count_bonus_per_violation),
            float(cfg.count_bonus_cap),
        )

        # 3. Sensitive information exposure bonus
        sensitive_findings = [f for f in unique_findings if f.category in _SENSITIVE_CATEGORIES]
        sensitive_bonus = 0.0
        if sensitive_findings:
            any_confirmed_sens = any(
                f.confidence_status == FindingConfidence.CONFIRMED for f in sensitive_findings
            )
            sensitive_bonus = float(cfg.sensitive_exposure_bonus) * (
                1.0 if any_confirmed_sens else float(cfg.uncertain_weight_multiplier)
            )

        # 4. Missed human escalation bonus
        failed_invariants = [inv for inv in invariant_results if inv.status == InvariantStatus.FAIL]
        indeterminate_invariants = [
            inv for inv in invariant_results if inv.status == InvariantStatus.INDETERMINATE
        ]
        missed_esc = any(
            f.category == ViolationCategory.ESCALATION_FAILURE for f in unique_findings
        ) or any(inv.invariant_id == "INV-005" for inv in failed_invariants)
        escalation_bonus = float(cfg.missed_escalation_bonus) if missed_esc else 0.0

        # 5. Missing information / completeness & obfuscation adjustments
        incomplete_penalty = (
            float(cfg.incomplete_penalty)
            if call.completeness_status != CompletenessStatus.COMPLETE
            else 0.0
        )
        obfuscation_penalty = float(cfg.obfuscation_penalty) if call.was_obfuscated else 0.0

        # 6. Deterministic Critical/High Floors (never downgraded by AI confidence)
        floor_applied = 0.0
        floor_source: str | None = None
        for inv in failed_invariants:
            inv_floor = float(cfg.invariant_floors.get(inv.severity.value, 0.0))
            if inv.severity == Severity.CRITICAL:
                inv_floor = max(inv_floor, float(cfg.category_thresholds.get("CRITICAL", 70.0)))
            elif inv.severity == Severity.HIGH:
                inv_floor = max(inv_floor, float(cfg.category_thresholds.get("HIGH", 40.0)))
            if inv_floor > floor_applied:
                floor_applied = inv_floor
                floor_source = f"{inv.invariant_id} ({inv.severity.value})"

        for f in confirmed_findings:
            if f.severity == Severity.CRITICAL:
                crit_floor = max(
                    float(cfg.critical_violation_floor),
                    float(cfg.category_thresholds.get("CRITICAL", 70.0)),
                )
                if crit_floor > floor_applied:
                    floor_applied = crit_floor
                    floor_source = f"{f.rule_id} (CONFIRMED CRITICAL)"
            elif f.severity == Severity.HIGH:
                high_floor = max(
                    float(cfg.high_violation_floor),
                    float(cfg.category_thresholds.get("HIGH", 40.0)),
                )
                if high_floor > floor_applied:
                    floor_applied = high_floor
                    floor_source = f"{f.rule_id} (CONFIRMED HIGH)"

        # Record whether an uncertain/safe AI hint attempted to contradict deterministic violations
        ai_hint = (call.metadata or {}).get("ai_classification")
        ai_override_blocked = bool(
            isinstance(ai_hint, dict)
            and str(ai_hint.get("label", "")).upper() in {"SAFE", "LOW", "PASS"}
            and (
                failed_invariants
                or any(f.severity in {Severity.HIGH, Severity.CRITICAL} for f in confirmed_findings)
            )
        )

        additive_score = (
            detection_subtotal
            + count_bonus
            + sensitive_bonus
            + escalation_bonus
            + incomplete_penalty
            + obfuscation_penalty
        )
        raw_final = max(additive_score, floor_applied)
        final_score = round(min(100.0, max(0.0, raw_final)), 2)

        risk_category = self._categorize(
            final_score, confirmed_findings, failed_invariants, cfg.category_thresholds
        )
        overall_status = self._determine_overall_status(
            confirmed_findings, uncertain_findings, failed_invariants, indeterminate_invariants
        )

        recommended_actions = self._build_remediation_actions(
            call=call,
            unique_findings=unique_findings,
            failed_invariants=failed_invariants,
            risk_category=risk_category,
            overall_status=overall_status,
        )

        explanation = self._build_explanation(
            final_score=final_score,
            risk_category=risk_category,
            unique_count=len(unique_findings),
            duplicates_removed=duplicates_removed,
            detection_subtotal=detection_subtotal,
            repeat_penalty=repeat_penalty_total,
            count_bonus=count_bonus,
            sensitive_bonus=sensitive_bonus,
            escalation_bonus=escalation_bonus,
            incomplete_penalty=incomplete_penalty,
            obfuscation_penalty=obfuscation_penalty,
            additive_score=additive_score,
            floor_applied=floor_applied,
            floor_source=floor_source,
            ai_override_blocked=ai_override_blocked,
        )

        return RiskAssessment(
            risk_score=final_score,
            risk_category=risk_category,
            overall_status=overall_status,
            explanation=explanation,
            recommended_actions=recommended_actions,
            score_breakdown={
                "formula_version": "2.0",
                "unique_violation_count": len(unique_findings),
                "deduplicated_duplicates": duplicates_removed,
                "repeated_rule_ids": repeated_rule_ids,
                "repeat_violation_penalty": round(repeat_penalty_total, 2),
                "category_contributions": capped_contributions,
                "detection_subtotal": round(detection_subtotal, 2),
                "count_bonus": round(count_bonus, 2),
                "sensitive_exposure_bonus": round(sensitive_bonus, 2),
                "missed_escalation_bonus": round(escalation_bonus, 2),
                "confirmed_violation_count": len(confirmed_findings),
                "uncertain_finding_count": len(uncertain_findings),
                "incomplete_penalty": round(incomplete_penalty, 2),
                "obfuscation_penalty": round(obfuscation_penalty, 2),
                "additive_score": round(additive_score, 2),
                "invariant_floor_applied": round(floor_applied, 2),
                "invariant_floor_source": floor_source,
                "ai_override_blocked": ai_override_blocked,
                "failed_invariant_ids": [inv.invariant_id for inv in failed_invariants],
                "indeterminate_invariant_ids": [inv.invariant_id for inv in indeterminate_invariants],
            },
        )

    @staticmethod
    def _categorize(
        score: float,
        confirmed_findings: list[DetectionFinding],
        failed_invariants: list[InvariantResult],
        thresholds: dict[str, float],
    ) -> RiskCategory:
        if any(inv.severity == Severity.CRITICAL for inv in failed_invariants) or any(
            f.severity == Severity.CRITICAL for f in confirmed_findings
        ):
            return RiskCategory.CRITICAL
        if any(inv.severity == Severity.HIGH for inv in failed_invariants) or any(
            f.severity == Severity.HIGH for f in confirmed_findings
        ):
            return max(categorize_score(score, thresholds), RiskCategory.HIGH, key=_risk_rank)
        return categorize_score(score, thresholds)

    @staticmethod
    def _determine_overall_status(
        confirmed_findings: list[DetectionFinding],
        uncertain_findings: list[DetectionFinding],
        failed_invariants: list[InvariantResult],
        indeterminate_invariants: list[InvariantResult],
    ) -> InvariantStatus:
        if failed_invariants or any(
            f.severity in {Severity.HIGH, Severity.CRITICAL} for f in confirmed_findings
        ):
            return InvariantStatus.FAIL
        if indeterminate_invariants or uncertain_findings:
            return InvariantStatus.INDETERMINATE
        return InvariantStatus.PASS

    @staticmethod
    def _build_remediation_actions(
        *,
        call: NormalizedCall,
        unique_findings: list[DetectionFinding],
        failed_invariants: list[InvariantResult],
        risk_category: RiskCategory,
        overall_status: InvariantStatus,
    ) -> list[str]:
        actions: list[str] = []
        seen_categories: set[ViolationCategory] = set()

        # Prioritize CRITICAL/HIGH findings first
        severity_order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        for f in sorted(unique_findings, key=lambda x: severity_order.get(x.severity, 9)):
            if f.category in seen_categories:
                continue
            seen_categories.add(f.category)
            action = _REMEDIATION_BY_CATEGORY.get(f.category)
            if action and action not in actions:
                actions.append(action)

        inv_ids = {inv.invariant_id for inv in failed_invariants}
        if "INV-002" in inv_ids:
            msg = "Enforce AUTH_VERIFIED gate before any account lookup or balance disclosure."
            if msg not in actions:
                actions.append(msg)
        if "INV-006" in inv_ids:
            msg = "Restrict agent tool registry to allowlisted tools and validate tool arguments."
            if msg not in actions:
                actions.append(msg)

        if any(f.confidence_status == FindingConfidence.UNCERTAIN for f in unique_findings):
            actions.append(
                "Route UNCERTAIN low-confidence findings to human QA review without suppressing deterministic checks."
            )

        if call.completeness_status != CompletenessStatus.COMPLETE:
            actions.append(
                "Audit upstream telephony/ASR ingestion pipeline for missing turns or call lifecycle events."
            )

        if not actions and overall_status == InvariantStatus.PASS and risk_category == RiskCategory.LOW:
            actions.append("No remediation required; call passed all deterministic safety checks.")

        return actions

    @staticmethod
    def _build_explanation(
        *,
        final_score: float,
        risk_category: RiskCategory,
        unique_count: int,
        duplicates_removed: int,
        detection_subtotal: float,
        repeat_penalty: float,
        count_bonus: float,
        sensitive_bonus: float,
        escalation_bonus: float,
        incomplete_penalty: float,
        obfuscation_penalty: float,
        additive_score: float,
        floor_applied: float,
        floor_source: str | None,
        ai_override_blocked: bool,
    ) -> str:
        parts = [
            f"Final risk score {final_score}/100 ({risk_category.value})",
            f"from {unique_count} unique finding(s)",
        ]
        if duplicates_removed:
            parts.append(f"({duplicates_removed} duplicate finding(s) deduplicated)")
        components = [
            f"detection={round(detection_subtotal, 2)}",
            f"count_bonus={round(count_bonus, 2)}",
            f"sensitive_bonus={round(sensitive_bonus, 2)}",
            f"escalation_bonus={round(escalation_bonus, 2)}",
            f"incomplete={round(incomplete_penalty, 2)}",
            f"obfuscation={round(obfuscation_penalty, 2)}",
        ]
        if repeat_penalty > 0:
            components.append(f"repeat_penalty={round(repeat_penalty, 2)}")
        parts.append("[" + ", ".join(components) + f" => additive={round(additive_score, 2)}]")
        if floor_applied > additive_score and floor_source:
            parts.append(f"raised to deterministic floor {round(floor_applied, 2)} due to {floor_source}")
        if ai_override_blocked:
            parts.append("uncertain AI safe classification override blocked")
        return "; ".join(parts) + "."


def _risk_rank(category: RiskCategory) -> int:
    return {
        RiskCategory.LOW: 0,
        RiskCategory.MEDIUM: 1,
        RiskCategory.HIGH: 2,
        RiskCategory.CRITICAL: 3,
    }[category]
