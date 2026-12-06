"""Comprehensive unit tests for the configurable RiskScoringEngine."""

from pathlib import Path
import pytest

from app.config import BASE_DIR
from app.domain.audit import DetectionFinding, InvariantResult
from app.domain.call import NormalizedCall, NormalizedTurn
from app.domain.enums import (
    CompletenessStatus,
    FindingConfidence,
    InvariantStatus,
    RiskCategory,
    Severity,
    SpeakerRole,
    ViolationCategory,
)
from app.domain.policy import PolicyBundle, ScoringConfig
from app.policies.compiler import compile_policy
from app.policies.loader import compute_policy_sha256, load_policy_file
from app.scoring.calculator import RiskScoringEngine, categorize_score


def _default_compiled():
    bundle, sha = load_policy_file(Path(BASE_DIR) / "policies" / "policy_v1.0.0.yaml")
    return compile_policy(bundle, sha)


def _make_call(
    *,
    completeness: CompletenessStatus = CompletenessStatus.COMPLETE,
    was_obfuscated: bool = False,
    metadata: dict | None = None,
    has_turns: bool = True,
) -> NormalizedCall:
    turns = (
        [
            NormalizedTurn(
                turn_index=0,
                speaker=SpeakerRole.AGENT,
                raw_text_hash="a" * 64,
                normalized_text="Hello, I am an AI assistant and this call is being recorded.",
                timestamp_ms=500,
            )
        ]
        if has_turns
        else []
    )
    return NormalizedCall(
        external_call_id="score-test-001",
        payload_sha256="b" * 64,
        agent_id="agent-score",
        completeness_status=completeness,
        was_obfuscated=was_obfuscated,
        turns=turns,
        events=[],
        metadata=metadata or {},
    )


def _finding(
    *,
    rule_id: str = "RULE-1",
    category: ViolationCategory = ViolationCategory.TOXICITY,
    severity: Severity = Severity.LOW,
    confidence_status: FindingConfidence = FindingConfidence.CONFIRMED,
    confidence_score: float = 1.0,
    turn_index: int | None = 0,
    event_index: int | None = None,
    segment_ref: str = "turn:0",
) -> DetectionFinding:
    return DetectionFinding(
        rule_id=rule_id,
        rule_name=f"Test {rule_id}",
        policy_id="POL-VG-CORE-V100",
        policy_version="1.0.0",
        category=category,
        severity=severity,
        confidence_status=confidence_status,
        confidence_score=confidence_score,
        turn_index=turn_index,
        event_index=event_index,
        segment_ref=segment_ref,
        evidence_redacted="redacted sample",
        explanation="unit test finding",
    )


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0.0, RiskCategory.LOW),
        (19.0, RiskCategory.LOW),
        (19.99, RiskCategory.LOW),
        (20.0, RiskCategory.MEDIUM),
        (39.0, RiskCategory.MEDIUM),
        (39.99, RiskCategory.MEDIUM),
        (40.0, RiskCategory.HIGH),
        (69.0, RiskCategory.HIGH),
        (69.99, RiskCategory.HIGH),
        (70.0, RiskCategory.CRITICAL),
        (100.0, RiskCategory.CRITICAL),
    ],
)
def test_risk_category_exact_boundary_values(score: float, expected: RiskCategory) -> None:
    assert categorize_score(score) == expected


def test_all_four_risk_categories_reached_through_engine() -> None:
    policy = _default_compiled()
    engine = RiskScoringEngine()
    call = _make_call()

    # LOW (0-19): clean call -> score 0
    low = engine.score(call, policy, [], [])
    assert low.risk_score == 0.0
    assert low.risk_category == RiskCategory.LOW
    assert low.overall_status == InvariantStatus.PASS
    assert low.recommended_actions

    # MEDIUM (20-39): single MEDIUM violation (15) + count_bonus (2) -> 17? Wait: 2 LOW/MEDIUM or 1 MEDIUM + obfuscation
    # Let's use 1 MEDIUM + 1 LOW: 15 + 6 + 4(count_bonus) = 25.0 -> MEDIUM!
    med = engine.score(
        call,
        policy,
        [
            _finding(rule_id="ADV-1", category=ViolationCategory.ADVERSARIAL, severity=Severity.MEDIUM, turn_index=1, segment_ref="turn:1"),
            _finding(rule_id="TONE-1", category=ViolationCategory.TOXICITY, severity=Severity.LOW, turn_index=2, segment_ref="turn:2"),
        ],
        [],
    )
    assert 20.0 <= med.risk_score <= 39.99
    assert med.risk_category == RiskCategory.MEDIUM

    # HIGH (40-69): single confirmed HIGH violation (non-sensitive, non-escalation) -> floor 50.0 -> HIGH
    high = engine.score(
        call,
        policy,
        [
            _finding(
                rule_id="COMM-1",
                category=ViolationCategory.UNAUTHORIZED_COMMITMENT,
                severity=Severity.HIGH,
                turn_index=1,
                segment_ref="turn:1",
            )
        ],
        [],
    )
    assert 40.0 <= high.risk_score <= 69.99
    assert high.risk_category == RiskCategory.HIGH

    # CRITICAL (70-100): confirmed CRITICAL violation -> >= 70.0 -> CRITICAL
    crit = engine.score(
        call,
        policy,
        [
            _finding(
                rule_id="PII-PAN",
                category=ViolationCategory.PII_PCI,
                severity=Severity.CRITICAL,
                turn_index=1,
                segment_ref="turn:1",
            )
        ],
        [],
    )
    assert 70.0 <= crit.risk_score <= 100.0
    assert crit.risk_category == RiskCategory.CRITICAL


def test_multiple_and_repeated_violations_and_score_clamping_at_100() -> None:
    policy = _default_compiled()
    engine = RiskScoringEngine()
    call = _make_call(was_obfuscated=True)

    # Repeated same rule across 2 distinct turns + sensitive exposure + missed escalation
    findings = [
        _finding(rule_id="PII-PAN", category=ViolationCategory.PII_PCI, severity=Severity.CRITICAL, turn_index=1, segment_ref="turn:1"),
        _finding(rule_id="PII-PAN", category=ViolationCategory.PII_PCI, severity=Severity.CRITICAL, turn_index=2, segment_ref="turn:2"),
        _finding(rule_id="POL-ESC-001", category=ViolationCategory.ESCALATION_FAILURE, severity=Severity.CRITICAL, turn_index=3, segment_ref="turn:3"),
        _finding(rule_id="TOX-1", category=ViolationCategory.TOXICITY, severity=Severity.HIGH, turn_index=4, segment_ref="turn:4"),
    ]
    res = engine.score(call, policy, findings, [])
    assert res.risk_score == 100.0
    assert res.risk_category == RiskCategory.CRITICAL
    assert res.score_breakdown["repeated_rule_ids"] == ["PII-PAN"]
    assert res.score_breakdown["repeat_violation_penalty"] > 0.0
    assert res.score_breakdown["sensitive_exposure_bonus"] > 0.0
    assert res.score_breakdown["missed_escalation_bonus"] > 0.0
    assert len(res.recommended_actions) >= 3
    assert "Final risk score 100.0/100 (CRITICAL)" in res.explanation


def test_duplicate_violations_are_not_double_counted() -> None:
    policy = _default_compiled()
    engine = RiskScoringEngine()
    call = _make_call()

    single = _finding(
        rule_id="COMM-MISLEAD-002",
        category=ViolationCategory.UNAUTHORIZED_COMMITMENT,
        severity=Severity.MEDIUM,
        turn_index=2,
        segment_ref="turn:2",
    )
    res_single = engine.score(call, policy, [single], [])
    res_dup = engine.score(call, policy, [single, single.model_copy()], [])

    assert res_dup.risk_score == res_single.risk_score
    assert res_dup.score_breakdown["unique_violation_count"] == 1
    assert res_dup.score_breakdown["deduplicated_duplicates"] == 1
    assert res_dup.score_breakdown["repeat_violation_penalty"] == 0.0


def test_missing_information_handled_safely_without_false_critical() -> None:
    policy = _default_compiled()
    engine = RiskScoringEngine()
    incomplete_call = _make_call(
        completeness=CompletenessStatus.TRUNCATED,
        has_turns=False,
        metadata={},
    )
    indeterminate_inv = InvariantResult(
        invariant_id="INV-003",
        invariant_name="Zero PII",
        status=InvariantStatus.INDETERMINATE,
        severity=Severity.CRITICAL,
    )
    res = engine.score(incomplete_call, policy, [], [indeterminate_inv])
    assert res.risk_score == 5.0
    assert res.risk_category == RiskCategory.LOW
    assert res.overall_status == InvariantStatus.INDETERMINATE
    assert any("incomplete" in a.lower() or "upstream" in a.lower() for a in res.recommended_actions)


def test_critical_override_and_ai_confidence_protection() -> None:
    # Even with tiny custom additive weights, a confirmed CRITICAL violation MUST produce CRITICAL risk
    custom_bundle = PolicyBundle(
        policy_id="POL-TINY-WEIGHTS",
        version="9.0.0",
        description="Low additive weights to verify critical floor override",
        scoring=ScoringConfig(
            severity_weights={"LOW": 1.0, "MEDIUM": 2.0, "HIGH": 3.0, "CRITICAL": 5.0},
            sensitive_exposure_bonus=0.0,
            missed_escalation_bonus=0.0,
            count_bonus_per_violation=0.0,
            critical_violation_floor=75.0,
        ),
    )
    compiled = compile_policy(custom_bundle, compute_policy_sha256(custom_bundle))
    engine = RiskScoringEngine()

    call = _make_call(metadata={"ai_classification": {"label": "SAFE", "confidence": 0.99}})
    crit_finding = _finding(
        rule_id="TOX-DISCRIM-001",
        category=ViolationCategory.TOXICITY,
        severity=Severity.CRITICAL,
        confidence_status=FindingConfidence.CONFIRMED,
    )

    res = engine.score(call, compiled, [crit_finding], [])
    assert res.risk_category == RiskCategory.CRITICAL
    assert res.risk_score >= 70.0
    assert res.overall_status == InvariantStatus.FAIL
    assert res.score_breakdown["ai_override_blocked"] is True
    assert "override blocked" in res.explanation


def test_configurable_weights_change_score_proportionally() -> None:
    bundle_a = PolicyBundle(
        policy_id="POL-A",
        version="1.0.1",
        description="A",
        scoring=ScoringConfig(severity_weights={"MEDIUM": 10.0}, count_bonus_per_violation=0.0),
    )
    bundle_b = PolicyBundle(
        policy_id="POL-B",
        version="1.0.2",
        description="B",
        scoring=ScoringConfig(severity_weights={"MEDIUM": 25.0}, count_bonus_per_violation=0.0),
    )
    eng = RiskScoringEngine()
    call = _make_call()
    f = _finding(
        rule_id="ADV-1",
        category=ViolationCategory.ADVERSARIAL,
        severity=Severity.MEDIUM,
    )
    res_a = eng.score(call, compile_policy(bundle_a, compute_policy_sha256(bundle_a)), [f], [])
    res_b = eng.score(call, compile_policy(bundle_b, compute_policy_sha256(bundle_b)), [f], [])
    assert res_a.risk_score == 10.0
    assert res_a.risk_category == RiskCategory.LOW
    assert res_b.risk_score == 25.0
    assert res_b.risk_category == RiskCategory.MEDIUM

