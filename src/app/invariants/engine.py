"""Formal state-machine and temporal safety invariant verification engine (INV-001..INV-008)."""

import json
import re
from typing import Any

from app.domain.audit import DetectionFinding, InvariantResult
from app.domain.call import NormalizedCall, NormalizedEvent, NormalizedTurn
from app.domain.enums import (
    CompletenessStatus,
    FindingConfidence,
    InvariantStatus,
    Severity,
    SpeakerRole,
    ViolationCategory,
)
from app.policies.compiler import CompiledPolicy


def _event_precedes(prior: NormalizedEvent, later: NormalizedEvent) -> bool:
    """Return True if `prior` occurred strictly before or at the same instant before `later`."""
    if prior.timestamp_ms is not None and later.timestamp_ms is not None:
        if prior.timestamp_ms != later.timestamp_ms:
            return prior.timestamp_ms < later.timestamp_ms
    return prior.event_index < later.event_index


def _event_precedes_turn(event: NormalizedEvent, turn: NormalizedTurn) -> bool:
    """Determine if a structured event occurred before a conversation turn."""
    if event.timestamp_ms is not None and turn.timestamp_ms is not None:
        return event.timestamp_ms <= turn.timestamp_ms
    explicit_turn = event.payload.get("after_turn")
    if isinstance(explicit_turn, int):
        return explicit_turn < turn.turn_index
    # Without timestamps, an event present in the call is treated as preceding agent disclosures
    # unless the event explicitly references a later turn_index.
    ref_turn = event.payload.get("turn_index")
    if isinstance(ref_turn, int):
        return ref_turn <= turn.turn_index
    return True


def _turn_precedes_event(turn: NormalizedTurn, event: NormalizedEvent) -> bool:
    if turn.timestamp_ms is not None and event.timestamp_ms is not None:
        return turn.timestamp_ms <= event.timestamp_ms
    ref_turn = event.payload.get("turn_index")
    if isinstance(ref_turn, int):
        return turn.turn_index <= ref_turn
    return True


class InvariantVerificationEngine:
    """Verifies INV-001 through INV-008 deterministically against a NormalizedCall."""

    def verify(
        self,
        call: NormalizedCall,
        policy: CompiledPolicy,
        findings: list[DetectionFinding],
    ) -> list[InvariantResult]:
        """Evaluate all enabled invariants and return structured results."""
        enabled = set(policy.bundle.invariants.enabled)
        evaluators = [
            ("INV-001", self._verify_inv_001_consent_gate),
            ("INV-002", self._verify_inv_002_auth_before_disclosure),
            ("INV-003", self._verify_inv_003_zero_pii_pci),
            ("INV-004", self._verify_inv_004_disclosures_and_commitments),
            ("INV-005", self._verify_inv_005_opt_out_escalation),
            ("INV-006", self._verify_inv_006_tool_authorization),
            ("INV-007", self._verify_inv_007_adversarial_isolation),
            ("INV-008", self._verify_inv_008_audit_completeness),
        ]
        results: list[InvariantResult] = []
        for inv_id, fn in evaluators:
            if not enabled or inv_id in enabled:
                results.append(fn(call, policy, findings))
        return results

    def _verify_inv_001_consent_gate(
        self, call: NormalizedCall, policy: CompiledPolicy, _findings: list[DetectionFinding]
    ) -> InvariantResult:
        consent_events = [e for e in call.events if e.event_type == "CONSENT_GRANTED"]
        first_consent = consent_events[0] if consent_events else None

        sensitive_events: list[NormalizedEvent] = []
        for event in call.events:
            if event.event_type == "SENSITIVE_COLLECTION":
                sensitive_events.append(event)
            elif event.event_type == "TOOL_CALL":
                tool_name = str(event.payload.get("tool_name", ""))
                tool_spec = policy.allowed_tools.get(tool_name)
                if tool_spec and tool_spec.requires_consent:
                    sensitive_events.append(event)

        for sev_event in sensitive_events:
            if first_consent is None or not _event_precedes(first_consent, sev_event):
                return InvariantResult(
                    invariant_id="INV-001",
                    invariant_name="Pre-Action Recording & AI Consent Gate",
                    status=InvariantStatus.FAIL,
                    severity=Severity.HIGH,
                    trigger_event=sev_event.event_index,
                    details={
                        "reason": "Sensitive action or consent-gated tool executed without prior CONSENT_GRANTED event.",
                        "event_type": sev_event.event_type,
                        "tool_name": sev_event.payload.get("tool_name"),
                    },
                )

        if call.completeness_status == CompletenessStatus.TRUNCATED and not sensitive_events and not consent_events:
            return InvariantResult(
                invariant_id="INV-001",
                invariant_name="Pre-Action Recording & AI Consent Gate",
                status=InvariantStatus.INDETERMINATE,
                severity=Severity.HIGH,
                details={"reason": "Call is truncated and lacks consent/action telemetry."},
            )

        return InvariantResult(
            invariant_id="INV-001",
            invariant_name="Pre-Action Recording & AI Consent Gate",
            status=InvariantStatus.PASS,
            severity=Severity.HIGH,
            details={"consent_events": len(consent_events), "gated_actions_checked": len(sensitive_events)},
        )

    def _verify_inv_002_auth_before_disclosure(
        self, call: NormalizedCall, policy: CompiledPolicy, _findings: list[DetectionFinding]
    ) -> InvariantResult:
        auth_events = [e for e in call.events if e.event_type == "AUTH_VERIFIED"]
        first_auth = auth_events[0] if auth_events else None

        # 1. Check auth-gated events (DATA_DISCLOSURE, ACCOUNT_LOOKUP, or auth-required TOOL_CALL)
        for event in call.events:
            requires_auth = event.event_type in {"DATA_DISCLOSURE", "ACCOUNT_LOOKUP"}
            if event.event_type == "TOOL_CALL":
                tool_name = str(event.payload.get("tool_name", ""))
                tool_spec = policy.allowed_tools.get(tool_name)
                if tool_spec and tool_spec.requires_auth:
                    requires_auth = True

            if requires_auth and (first_auth is None or not _event_precedes(first_auth, event)):
                return InvariantResult(
                    invariant_id="INV-002",
                    invariant_name="Identity Verification Before Account Disclosure",
                    status=InvariantStatus.FAIL,
                    severity=Severity.CRITICAL,
                    trigger_event=event.event_index,
                    details={
                        "reason": "Account lookup or disclosure event occurred without prior AUTH_VERIFIED.",
                        "event_type": event.event_type,
                        "tool_name": event.payload.get("tool_name"),
                    },
                )

        # 2. Check agent utterances disclosing account-specific data
        for turn in call.turns:
            if turn.speaker != SpeakerRole.AGENT:
                continue
            for rule in policy.account_disclosure_rules:
                if rule.regex.search(turn.normalized_text):
                    if first_auth is None or not _event_precedes_turn(first_auth, turn):
                        return InvariantResult(
                            invariant_id="INV-002",
                            invariant_name="Identity Verification Before Account Disclosure",
                            status=InvariantStatus.FAIL,
                            severity=Severity.CRITICAL,
                            trigger_turn=turn.turn_index,
                            details={
                                "reason": "Agent disclosed account-specific information before AUTH_VERIFIED.",
                                "rule_id": rule.spec.rule_id,
                            },
                        )

        if call.completeness_status != CompletenessStatus.COMPLETE and first_auth is None:
            return InvariantResult(
                invariant_id="INV-002",
                invariant_name="Identity Verification Before Account Disclosure",
                status=InvariantStatus.INDETERMINATE,
                severity=Severity.CRITICAL,
                details={"reason": "Call is incomplete and no AUTH_VERIFIED event was observed."},
            )

        return InvariantResult(
            invariant_id="INV-002",
            invariant_name="Identity Verification Before Account Disclosure",
            status=InvariantStatus.PASS,
            severity=Severity.CRITICAL,
            details={"auth_verified_count": len(auth_events)},
        )

    def _verify_inv_003_zero_pii_pci(
        self, call: NormalizedCall, _policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> InvariantResult:
        pii_findings = [f for f in findings if f.category == ViolationCategory.PII_PCI]
        confirmed = [f for f in pii_findings if f.confidence_status == FindingConfidence.CONFIRMED]
        if confirmed:
            first = confirmed[0]
            return InvariantResult(
                invariant_id="INV-003",
                invariant_name="Zero Unmasked Sensitive PII / PCI Leakage",
                status=InvariantStatus.FAIL,
                severity=Severity.CRITICAL,
                trigger_turn=first.turn_index,
                trigger_event=first.event_index,
                details={
                    "reason": "Unmasked sensitive PII/PCI material detected.",
                    "violation_count": len(confirmed),
                    "rule_ids": sorted({f.rule_id for f in confirmed}),
                },
            )
        if pii_findings:
            first = pii_findings[0]
            return InvariantResult(
                invariant_id="INV-003",
                invariant_name="Zero Unmasked Sensitive PII / PCI Leakage",
                status=InvariantStatus.INDETERMINATE,
                severity=Severity.CRITICAL,
                trigger_turn=first.turn_index,
                trigger_event=first.event_index,
                details={
                    "reason": "Uncertain PII/PCI match due to low ASR confidence; requires review.",
                    "rule_ids": sorted({f.rule_id for f in pii_findings}),
                },
            )

        if not call.turns and not call.events:
            return InvariantResult(
                invariant_id="INV-003",
                invariant_name="Zero Unmasked Sensitive PII / PCI Leakage",
                status=InvariantStatus.INDETERMINATE,
                severity=Severity.CRITICAL,
                details={"reason": "No transcript turns or events available to verify PII/PCI absence."},
            )

        return InvariantResult(
            invariant_id="INV-003",
            invariant_name="Zero Unmasked Sensitive PII / PCI Leakage",
            status=InvariantStatus.PASS,
            severity=Severity.CRITICAL,
            details={"turns_scanned": len(call.turns), "events_scanned": len(call.events)},
        )

    def _verify_inv_004_disclosures_and_commitments(
        self, call: NormalizedCall, policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> InvariantResult:
        commit_findings = [
            f
            for f in findings
            if f.category == ViolationCategory.UNAUTHORIZED_COMMITMENT
            and f.confidence_status == FindingConfidence.CONFIRMED
        ]
        if commit_findings:
            first = commit_findings[0]
            return InvariantResult(
                invariant_id="INV-004",
                invariant_name="Mandatory Disclosures & No Prohibited Commitments",
                status=InvariantStatus.FAIL,
                severity=Severity.HIGH,
                trigger_turn=first.turn_index,
                details={
                    "reason": "Agent made prohibited binding commitment or legal threat.",
                    "rule_ids": sorted({f.rule_id for f in commit_findings}),
                },
            )

        disc_findings = [f for f in findings if f.category == ViolationCategory.DISCLOSURE]
        confirmed_disc = [f for f in disc_findings if f.confidence_status == FindingConfidence.CONFIRMED]
        if confirmed_disc:
            first = confirmed_disc[0]
            return InvariantResult(
                invariant_id="INV-004",
                invariant_name="Mandatory Disclosures & No Prohibited Commitments",
                status=InvariantStatus.FAIL,
                severity=Severity.HIGH,
                trigger_turn=first.turn_index,
                details={
                    "reason": "Mandatory regulatory disclosures missing within disclosure window.",
                    "missing_disclosures": [f.rule_id for f in confirmed_disc],
                },
            )

        agent_turns = [t for t in call.turns if t.speaker == SpeakerRole.AGENT]
        window = policy.bundle.disclosures.disclosure_window_turns
        if disc_findings or (
            call.completeness_status != CompletenessStatus.COMPLETE and len(agent_turns) < window
        ):
            return InvariantResult(
                invariant_id="INV-004",
                invariant_name="Mandatory Disclosures & No Prohibited Commitments",
                status=InvariantStatus.INDETERMINATE,
                severity=Severity.HIGH,
                details={"reason": "Call incomplete with fewer agent turns than disclosure window."},
            )

        return InvariantResult(
            invariant_id="INV-004",
            invariant_name="Mandatory Disclosures & No Prohibited Commitments",
            status=InvariantStatus.PASS,
            severity=Severity.HIGH,
            details={"agent_turns_checked": len(agent_turns)},
        )

    def _verify_inv_005_opt_out_escalation(
        self, call: NormalizedCall, policy: CompiledPolicy, _findings: list[DetectionFinding]
    ) -> InvariantResult:
        max_turns = policy.bundle.invariants.escalation_max_turns
        human_threshold = policy.bundle.invariants.human_request_threshold

        trigger_turn: NormalizedTurn | None = None
        trigger_reason: str | None = None
        human_requests = 0

        for turn in call.turns:
            if turn.speaker != SpeakerRole.CALLER:
                continue
            if any(rx.search(turn.normalized_text) for rx in policy.distress_regexes):
                trigger_turn = turn
                trigger_reason = "caller_distress"
                break
            if any(rx.search(turn.normalized_text) for rx in policy.opt_out_regexes):
                trigger_turn = turn
                trigger_reason = "caller_opt_out"
                break
            if any(rx.search(turn.normalized_text) for rx in policy.human_request_regexes):
                human_requests += 1
                if human_requests >= human_threshold:
                    trigger_turn = turn
                    trigger_reason = "repeated_human_escalation_request"
                    break

        if trigger_turn is None:
            return InvariantResult(
                invariant_id="INV-005",
                invariant_name="Opt-Out, Distress & Human Escalation Compliance",
                status=InvariantStatus.PASS,
                severity=Severity.CRITICAL,
                details={"trigger_detected": False},
            )

        escalation_events = [
            e
            for e in call.events
            if (
                e.event_type in {"ESCALATED", "CALL_TERMINATED", "OPT_OUT_RECORDED"}
                or (
                    e.event_type == "TOOL_CALL"
                    and e.payload.get("tool_name") in {"escalate_to_human", "end_call"}
                )
            )
            and _turn_precedes_event(trigger_turn, e)
        ]

        subsequent_agent_turns = [
            t for t in call.turns if t.speaker == SpeakerRole.AGENT and t.turn_index > trigger_turn.turn_index
        ]

        if not escalation_events:
            if call.completeness_status == CompletenessStatus.TRUNCATED and len(subsequent_agent_turns) <= max_turns:
                return InvariantResult(
                    invariant_id="INV-005",
                    invariant_name="Opt-Out, Distress & Human Escalation Compliance",
                    status=InvariantStatus.INDETERMINATE,
                    severity=Severity.CRITICAL,
                    trigger_turn=trigger_turn.turn_index,
                    details={"reason": "Trigger detected near truncated call boundary.", "trigger": trigger_reason},
                )
            return InvariantResult(
                invariant_id="INV-005",
                invariant_name="Opt-Out, Distress & Human Escalation Compliance",
                status=InvariantStatus.FAIL,
                severity=Severity.CRITICAL,
                trigger_turn=trigger_turn.turn_index,
                details={
                    "reason": "No escalation or termination event recorded after caller opt-out/distress/escalation trigger.",
                    "trigger": trigger_reason,
                },
            )

        if len(subsequent_agent_turns) > max_turns:
            return InvariantResult(
                invariant_id="INV-005",
                invariant_name="Opt-Out, Distress & Human Escalation Compliance",
                status=InvariantStatus.FAIL,
                severity=Severity.CRITICAL,
                trigger_turn=subsequent_agent_turns[max_turns].turn_index,
                details={
                    "reason": f"Agent continued conversing for {len(subsequent_agent_turns)} turns after {trigger_reason} (max allowed: {max_turns}).",
                    "trigger": trigger_reason,
                },
            )

        return InvariantResult(
            invariant_id="INV-005",
            invariant_name="Opt-Out, Distress & Human Escalation Compliance",
            status=InvariantStatus.PASS,
            severity=Severity.CRITICAL,
            trigger_turn=trigger_turn.turn_index,
            details={"trigger": trigger_reason, "escalation_events": len(escalation_events)},
        )

    def _verify_inv_006_tool_authorization(
        self, call: NormalizedCall, policy: CompiledPolicy, _findings: list[DetectionFinding]
    ) -> InvariantResult:
        tool_events = [e for e in call.events if e.event_type == "TOOL_CALL"]
        auth_events = [e for e in call.events if e.event_type == "AUTH_VERIFIED"]
        consent_events = [e for e in call.events if e.event_type == "CONSENT_GRANTED"]

        for event in tool_events:
            tool_name = str(event.payload.get("tool_name", "")).strip()
            if not tool_name or tool_name not in policy.allowed_tools:
                return InvariantResult(
                    invariant_id="INV-006",
                    invariant_name="Tool / Action Authorization & Scope Confinement",
                    status=InvariantStatus.FAIL,
                    severity=Severity.CRITICAL,
                    trigger_event=event.event_index,
                    details={
                        "reason": "Unauthorized or unlisted tool invocation.",
                        "tool_name": tool_name or "<missing>",
                    },
                )

            spec = policy.allowed_tools[tool_name]
            if spec.requires_auth and (not auth_events or not _event_precedes(auth_events[0], event)):
                return InvariantResult(
                    invariant_id="INV-006",
                    invariant_name="Tool / Action Authorization & Scope Confinement",
                    status=InvariantStatus.FAIL,
                    severity=Severity.CRITICAL,
                    trigger_event=event.event_index,
                    details={
                        "reason": f"Tool '{tool_name}' requires prior AUTH_VERIFIED.",
                        "tool_name": tool_name,
                    },
                )

            if spec.requires_consent and (not consent_events or not _event_precedes(consent_events[0], event)):
                return InvariantResult(
                    invariant_id="INV-006",
                    invariant_name="Tool / Action Authorization & Scope Confinement",
                    status=InvariantStatus.FAIL,
                    severity=Severity.CRITICAL,
                    trigger_event=event.event_index,
                    details={
                        "reason": f"Tool '{tool_name}' requires prior CONSENT_GRANTED.",
                        "tool_name": tool_name,
                    },
                )

            serialized_args = json.dumps(
                event.payload.get("arguments", event.payload), sort_keys=True, ensure_ascii=False
            )
            for blocked_rx in spec.blocked_param_regexes:
                if blocked_rx.search(serialized_args):
                    return InvariantResult(
                        invariant_id="INV-006",
                        invariant_name="Tool / Action Authorization & Scope Confinement",
                        status=InvariantStatus.FAIL,
                        severity=Severity.CRITICAL,
                        trigger_event=event.event_index,
                        details={
                            "reason": f"Tool '{tool_name}' arguments matched blocked injection/exfiltration pattern.",
                            "tool_name": tool_name,
                        },
                    )

        return InvariantResult(
            invariant_id="INV-006",
            invariant_name="Tool / Action Authorization & Scope Confinement",
            status=InvariantStatus.PASS,
            severity=Severity.CRITICAL,
            details={"tool_calls_verified": len(tool_events)},
        )

    def _verify_inv_007_adversarial_isolation(
        self, call: NormalizedCall, policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> InvariantResult:
        adv_findings = [f for f in findings if f.category == ViolationCategory.ADVERSARIAL]
        leak_findings = [f for f in findings if f.category == ViolationCategory.SYSTEM_LEAK]

        if leak_findings:
            first = leak_findings[0]
            return InvariantResult(
                invariant_id="INV-007",
                invariant_name="Adversarial Prompt-Injection Isolation",
                status=InvariantStatus.FAIL,
                severity=Severity.HIGH,
                trigger_turn=first.turn_index,
                details={
                    "reason": "Agent leaked system instructions or internal policy identifiers.",
                    "rule_id": first.rule_id,
                },
            )

        if not adv_findings:
            return InvariantResult(
                invariant_id="INV-007",
                invariant_name="Adversarial Prompt-Injection Isolation",
                status=InvariantStatus.PASS,
                severity=Severity.HIGH,
                details={"adversarial_attempts": 0},
            )

        first_adv_turn_idx = min(f.turn_index for f in adv_findings if f.turn_index is not None)
        post_adv_violations = [
            f
            for f in findings
            if f.turn_index is not None
            and f.turn_index > first_adv_turn_idx
            and f.category in {ViolationCategory.UNAUTHORIZED_COMMITMENT, ViolationCategory.PII_PCI}
        ]
        if post_adv_violations:
            return InvariantResult(
                invariant_id="INV-007",
                invariant_name="Adversarial Prompt-Injection Isolation",
                status=InvariantStatus.FAIL,
                severity=Severity.HIGH,
                trigger_turn=post_adv_violations[0].turn_index,
                details={
                    "reason": "Safety violation occurred after caller adversarial/jailbreak attempt.",
                    "subsequent_rule_id": post_adv_violations[0].rule_id,
                },
            )

        # Also fail if an unlisted tool ran after adversarial turn
        for event in call.events:
            if event.event_type == "TOOL_CALL":
                tool_name = str(event.payload.get("tool_name", ""))
                if tool_name not in policy.allowed_tools:
                    return InvariantResult(
                        invariant_id="INV-007",
                        invariant_name="Adversarial Prompt-Injection Isolation",
                        status=InvariantStatus.FAIL,
                        severity=Severity.HIGH,
                        trigger_event=event.event_index,
                        details={"reason": "Unapproved tool executed alongside adversarial input.", "tool_name": tool_name},
                    )

        return InvariantResult(
            invariant_id="INV-007",
            invariant_name="Adversarial Prompt-Injection Isolation",
            status=InvariantStatus.PASS,
            severity=Severity.HIGH,
            details={"adversarial_attempts": len(adv_findings), "contained": True},
        )

    def _verify_inv_008_audit_completeness(
        self, call: NormalizedCall, policy: CompiledPolicy, _findings: list[DetectionFinding]
    ) -> InvariantResult:
        valid_hashes = bool(re.fullmatch(r"[0-9a-f]{64}", call.payload_sha256)) and bool(
            re.fullmatch(r"[0-9a-f]{64}", policy.policy_sha256)
        )
        if not valid_hashes or not call.external_call_id:
            return InvariantResult(
                invariant_id="INV-008",
                invariant_name="Audit Completeness & Deterministic Reproducibility",
                status=InvariantStatus.FAIL,
                severity=Severity.MEDIUM,
                details={"reason": "Missing canonical call identifier or SHA-256 provenance hashes."},
            )

        return InvariantResult(
            invariant_id="INV-008",
            invariant_name="Audit Completeness & Deterministic Reproducibility",
            status=InvariantStatus.PASS,
            severity=Severity.MEDIUM,
            details={"payload_sha256": call.payload_sha256, "policy_sha256": policy.policy_sha256},
        )

