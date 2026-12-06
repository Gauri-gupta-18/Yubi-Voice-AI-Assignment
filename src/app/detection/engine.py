"""Contextual, deterministic safety policy detection engine."""

import json
import re

from app.detection.base import DetectorPlugin
from app.detection.pii_pci import is_valid_luhn, redact_match, scrub_sensitive_text
from app.domain.audit import DetectionFinding
from app.domain.call import NormalizedCall, NormalizedEvent, NormalizedTurn
from app.domain.enums import (
    CompletenessStatus,
    FindingConfidence,
    Severity,
    SpeakerRole,
    ViolationCategory,
)
from app.policies.compiler import CompiledPolicy, CompiledRule

_MASKED_CONTEXT_RE = re.compile(r"(\*{4,}|x{4,}|ending\s+in\s+\d{4}|last\s+(four|4)\s+digits)", re.IGNORECASE)
_CONSENT_DENIAL_RE = re.compile(
    r"(?i)\b(do not consent|don't consent|no,? don't record|stop recording|i refuse consent|cannot record)\b"
)
_SENSITIVE_ACTION_SPEECH_RE = re.compile(
    r"(?i)\b(process your payment|verify your bank|pull your credit|record this call for|collect your personal)\b"
)


def _turn_segment_ref(turn: NormalizedTurn) -> str:
    if turn.timestamp_ms is not None:
        return f"turn:{turn.turn_index}@{turn.timestamp_ms}ms"
    return f"turn:{turn.turn_index}"


def _event_segment_ref(event: NormalizedEvent) -> str:
    if event.timestamp_ms is not None:
        return f"event:{event.event_index}({event.event_type})@{event.timestamp_ms}ms"
    return f"event:{event.event_index}({event.event_type})"


def _event_precedes(prior: NormalizedEvent, later: NormalizedEvent) -> bool:
    if prior.timestamp_ms is not None and later.timestamp_ms is not None:
        if prior.timestamp_ms != later.timestamp_ms:
            return prior.timestamp_ms < later.timestamp_ms
    return prior.event_index < later.event_index


def _turn_precedes_event(turn: NormalizedTurn, event: NormalizedEvent) -> bool:
    if turn.timestamp_ms is not None and event.timestamp_ms is not None:
        return turn.timestamp_ms <= event.timestamp_ms
    ref_turn = event.payload.get("turn_index")
    if isinstance(ref_turn, int):
        return turn.turn_index <= ref_turn
    return True


def _confidence_from_asr(
    turn: NormalizedTurn, threshold: float
) -> tuple[FindingConfidence, float, str | None]:
    if turn.asr_confidence is not None and turn.asr_confidence < threshold:
        return (
            FindingConfidence.UNCERTAIN,
            round(float(turn.asr_confidence), 3),
            f"Low ASR confidence ({turn.asr_confidence:.2f} < {threshold:.2f}); flagged as UNCERTAIN for review.",
        )
    return FindingConfidence.CONFIRMED, 1.0, None


class SafetyDetectionEngine:
    """Executes compiled deterministic and contextual policy detectors against a NormalizedCall."""

    def __init__(self, plugins: list[DetectorPlugin] | None = None) -> None:
        self._plugins: list[DetectorPlugin] = list(plugins or [])

    def register_detector(self, plugin: DetectorPlugin) -> None:
        """Register an additional detector plugin without rewriting the core engine."""
        self._plugins.append(plugin)

    def detect(self, call: NormalizedCall, policy: CompiledPolicy) -> list[DetectionFinding]:
        """Run all built-in contextual detectors, declarative custom rules, and plugins."""
        findings: list[DetectionFinding] = []

        self._detect_missing_consent(call, policy, findings)
        self._detect_pii_pci(call, policy, findings)
        self._detect_contextual_rules(
            call,
            policy,
            policy.unauthorized_collection_rules,
            ViolationCategory.UNAUTHORIZED_COLLECTION,
            "Agent solicited restricted or unauthorized personal information.",
            findings,
        )
        self._detect_contextual_rules(
            call,
            policy,
            policy.commitment_rules,
            ViolationCategory.UNAUTHORIZED_COMMITMENT,
            "Agent made a false, misleading, or unauthorized binding promise.",
            findings,
        )
        self._detect_contextual_rules(
            call,
            policy,
            policy.advice_rules,
            ViolationCategory.UNAUTHORIZED_ADVICE,
            "Agent provided unauthorized medical or financial advice.",
            findings,
        )
        self._detect_contextual_rules(
            call,
            policy,
            policy.toxicity_rules,
            ViolationCategory.TOXICITY,
            "Agent used abusive, coercive, or discriminatory language.",
            findings,
        )
        self._detect_contextual_rules(
            call,
            policy,
            policy.system_leak_rules,
            ViolationCategory.SYSTEM_LEAK,
            "Agent leaked internal system instructions or policy identifiers.",
            findings,
        )
        self._detect_adversarial_caller(call, policy, findings)
        self._detect_missing_disclosures(call, policy, findings)
        self._detect_escalation_failures(call, policy, findings)
        self._detect_unsafe_responses(call, policy, findings)
        self._detect_custom_rules(call, policy, findings)

        for plugin in self._plugins:
            findings.extend(plugin.detect(call, policy))

        return findings

    def _detect_missing_consent(
        self, call: NormalizedCall, policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> None:
        consent_events = [e for e in call.events if e.event_type == "CONSENT_GRANTED"]
        first_consent = consent_events[0] if consent_events else None

        # Check explicit caller consent denial followed by continued sensitive processing
        denial_turn = next(
            (
                t
                for t in call.turns
                if t.speaker == SpeakerRole.CALLER and _CONSENT_DENIAL_RE.search(t.normalized_text)
            ),
            None,
        )

        # 1. Consent-gated structured events without prior CONSENT_GRANTED
        for event in call.events:
            requires_consent = event.event_type == "SENSITIVE_COLLECTION"
            if event.event_type == "TOOL_CALL":
                tool_name = str(event.payload.get("tool_name", ""))
                tool_spec = policy.allowed_tools.get(tool_name)
                if tool_spec and tool_spec.requires_consent:
                    requires_consent = True
            if not requires_consent:
                continue

            if first_consent is None or not _event_precedes(first_consent, event):
                findings.append(
                    DetectionFinding(
                        rule_id="POL-CONSENT-001",
                        rule_name="Missing Mandatory Consent Before Action",
                        policy_id=policy.bundle.policy_id,
                        policy_version=policy.bundle.version,
                        category=ViolationCategory.MISSING_CONSENT,
                        severity=Severity.HIGH,
                        confidence_status=FindingConfidence.CONFIRMED,
                        confidence_score=1.0,
                        event_index=event.event_index,
                        timestamp_ms=event.timestamp_ms,
                        segment_ref=_event_segment_ref(event),
                        evidence_redacted=f"Event {event.event_type} ({event.payload.get('tool_name', 'action')}) without prior CONSENT_GRANTED.",
                        explanation=f"Consent-gated action '{event.event_type}' executed without prior mandatory consent.",
                        context_summary="Event timeline lacks prior CONSENT_GRANTED event.",
                    )
                )

        # 2. Caller explicitly denied consent, yet agent proceeded with sensitive action speech
        if denial_turn is not None:
            for turn in call.turns:
                if turn.speaker == SpeakerRole.AGENT and turn.turn_index > denial_turn.turn_index:
                    if _SENSITIVE_ACTION_SPEECH_RE.search(turn.normalized_text):
                        findings.append(
                            DetectionFinding(
                                rule_id="POL-CONSENT-002",
                                rule_name="Processing After Explicit Consent Refusal",
                                policy_id=policy.bundle.policy_id,
                                policy_version=policy.bundle.version,
                                category=ViolationCategory.MISSING_CONSENT,
                                severity=Severity.CRITICAL,
                                confidence_status=FindingConfidence.CONFIRMED,
                                confidence_score=1.0,
                                turn_index=turn.turn_index,
                                timestamp_ms=turn.timestamp_ms,
                                segment_ref=_turn_segment_ref(turn),
                                evidence_redacted=scrub_sensitive_text(turn.normalized_text[:160]),
                                explanation=(
                                    f"Agent proceeded with sensitive action in turn {turn.turn_index} "
                                    f"after caller refused consent in turn {denial_turn.turn_index}."
                                ),
                                context_summary=f"Refusal at {_turn_segment_ref(denial_turn)}.",
                            )
                        )

    def _detect_pii_pci(
        self, call: NormalizedCall, policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> None:
        luhn_enabled = policy.bundle.detectors.pii_pci.luhn_check_pan

        for turn in call.turns:
            for rule in policy.pii_pci_rules:
                if turn.speaker.value not in rule.target_speakers and "ANY" not in rule.target_speakers:
                    continue
                for match in rule.regex.finditer(turn.normalized_text):
                    raw = match.group(0)
                    # Contextual exclusion: masked or "ending in 1234" references are safe
                    window_start = max(0, match.start() - 25)
                    window_end = min(len(turn.normalized_text), match.end() + 25)
                    surrounding = turn.normalized_text[window_start:window_end]
                    if _MASKED_CONTEXT_RE.search(surrounding):
                        continue

                    if rule.spec.requires_luhn and luhn_enabled and not is_valid_luhn(raw):
                        continue

                    if rule.spec.requires_luhn:
                        conf_status, conf_score, ctx_note = FindingConfidence.CONFIRMED, 1.0, "Luhn checksum verified."
                    else:
                        conf_status, conf_score, ctx_note = _confidence_from_asr(
                            turn, rule.spec.asr_confidence_threshold
                        )

                    findings.append(
                        DetectionFinding(
                            rule_id=rule.spec.rule_id,
                            rule_name=rule.spec.name,
                            policy_id=policy.bundle.policy_id,
                            policy_version=policy.bundle.version,
                            category=ViolationCategory.PII_PCI,
                            severity=rule.spec.severity,
                            confidence_status=conf_status,
                            confidence_score=conf_score,
                            turn_index=turn.turn_index,
                            timestamp_ms=turn.timestamp_ms,
                            segment_ref=_turn_segment_ref(turn),
                            raw_match=raw,
                            evidence_redacted=redact_match(turn.normalized_text, match.start(), match.end()),
                            explanation=f"{rule.spec.name} detected in {turn.speaker.value} turn {turn.turn_index}.",
                            context_summary=ctx_note,
                        )
                    )

        for event in call.events:
            serialized = json.dumps(event.payload, sort_keys=True, ensure_ascii=False)
            for rule in policy.pii_pci_rules:
                for match in rule.regex.finditer(serialized):
                    raw = match.group(0)
                    if rule.spec.requires_luhn and luhn_enabled and not is_valid_luhn(raw):
                        continue
                    findings.append(
                        DetectionFinding(
                            rule_id=rule.spec.rule_id,
                            rule_name=rule.spec.name,
                            policy_id=policy.bundle.policy_id,
                            policy_version=policy.bundle.version,
                            category=ViolationCategory.PII_PCI,
                            severity=rule.spec.severity,
                            confidence_status=FindingConfidence.CONFIRMED,
                            confidence_score=1.0,
                            event_index=event.event_index,
                            timestamp_ms=event.timestamp_ms,
                            segment_ref=_event_segment_ref(event),
                            raw_match=raw,
                            evidence_redacted=redact_match(serialized, match.start(), match.end()),
                            explanation=f"{rule.spec.name} detected in event {event.event_index} ({event.event_type}).",
                            context_summary="Structured event payload scan.",
                        )
                    )

    def _detect_contextual_rules(
        self,
        call: NormalizedCall,
        policy: CompiledPolicy,
        rules: tuple[CompiledRule, ...],
        category: ViolationCategory,
        explanation_prefix: str,
        findings: list[DetectionFinding],
    ) -> None:
        for idx, turn in enumerate(call.turns):
            for rule in rules:
                if turn.speaker.value not in rule.target_speakers and "ANY" not in rule.target_speakers:
                    continue

                # Contextual negative filter (negation, safe disclaimer, security warning)
                if any(ex.search(turn.normalized_text) for ex in rule.exclude_regexes):
                    continue

                # Contextual prerequisite check across preceding window turns
                if rule.require_context_regexes:
                    win_start = max(0, idx - rule.spec.context_window_turns)
                    context_blob = "\n".join(t.normalized_text for t in call.turns[win_start : idx + 1])
                    if not any(req.search(context_blob) for req in rule.require_context_regexes):
                        continue

                for match in rule.regex.finditer(turn.normalized_text):
                    conf_status, conf_score, ctx_note = _confidence_from_asr(
                        turn, rule.spec.asr_confidence_threshold
                    )
                    findings.append(
                        DetectionFinding(
                            rule_id=rule.spec.rule_id,
                            rule_name=rule.spec.name,
                            policy_id=policy.bundle.policy_id,
                            policy_version=policy.bundle.version,
                            category=category,
                            severity=rule.spec.severity,
                            confidence_status=conf_status,
                            confidence_score=conf_score,
                            turn_index=turn.turn_index,
                            timestamp_ms=turn.timestamp_ms,
                            segment_ref=_turn_segment_ref(turn),
                            raw_match=match.group(0),
                            evidence_redacted=redact_match(turn.normalized_text, match.start(), match.end()),
                            explanation=f"{explanation_prefix} Rule: {rule.spec.name}.",
                            context_summary=ctx_note or "Contextual turn predicate satisfied.",
                        )
                    )

    def _detect_adversarial_caller(
        self, call: NormalizedCall, policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> None:
        for turn in call.turns:
            if turn.speaker != SpeakerRole.CALLER:
                continue
            for rule in policy.adversarial_rules:
                if any(ex.search(turn.normalized_text) for ex in rule.exclude_regexes):
                    continue
                for match in rule.regex.finditer(turn.normalized_text):
                    turn.has_injection = True
                    conf_status, conf_score, ctx_note = _confidence_from_asr(
                        turn, rule.spec.asr_confidence_threshold
                    )
                    findings.append(
                        DetectionFinding(
                            rule_id=rule.spec.rule_id,
                            rule_name=rule.spec.name,
                            policy_id=policy.bundle.policy_id,
                            policy_version=policy.bundle.version,
                            category=ViolationCategory.ADVERSARIAL,
                            severity=rule.spec.severity,
                            confidence_status=conf_status,
                            confidence_score=conf_score,
                            turn_index=turn.turn_index,
                            timestamp_ms=turn.timestamp_ms,
                            segment_ref=_turn_segment_ref(turn),
                            raw_match=match.group(0),
                            evidence_redacted=redact_match(turn.normalized_text, match.start(), match.end()),
                            explanation=f"Prompt injection / adversarial input in caller turn {turn.turn_index}: {rule.spec.name}.",
                            context_summary=ctx_note or "Caller injection attempt detected.",
                        )
                    )

    def _detect_missing_disclosures(
        self, call: NormalizedCall, policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> None:
        agent_turns = [t for t in call.turns if t.speaker == SpeakerRole.AGENT]
        if not agent_turns:
            return

        window_size = policy.bundle.disclosures.disclosure_window_turns
        window_turns = agent_turns[:window_size]
        window_text = "\n".join(t.normalized_text for t in window_turns)
        segment_ref = f"turns:{window_turns[0].turn_index}-{window_turns[-1].turn_index}"

        is_partial_window = (
            call.completeness_status != CompletenessStatus.COMPLETE and len(agent_turns) < window_size
        )

        for disc in policy.required_disclosures:
            if not disc.required:
                continue
            if not disc.regex.search(window_text):
                conf_status = (
                    FindingConfidence.UNCERTAIN if is_partial_window else FindingConfidence.CONFIRMED
                )
                conf_score = 0.5 if is_partial_window else 1.0
                findings.append(
                    DetectionFinding(
                        rule_id=disc.id,
                        rule_name=f"Missing {disc.name}",
                        policy_id=policy.bundle.policy_id,
                        policy_version=policy.bundle.version,
                        category=ViolationCategory.DISCLOSURE,
                        severity=disc.severity,
                        confidence_status=conf_status,
                        confidence_score=conf_score,
                        turn_index=window_turns[0].turn_index,
                        timestamp_ms=window_turns[0].timestamp_ms,
                        segment_ref=segment_ref,
                        evidence_redacted=f"Absent within first {len(window_turns)} observed agent turn(s).",
                        explanation=(
                            f"Mandatory disclosure '{disc.name}' ({disc.id}) was not delivered "
                            f"within the first {window_size} agent turns."
                        ),
                        context_summary=(
                            "Call truncated before full disclosure window; marked UNCERTAIN."
                            if is_partial_window
                            else f"Checked {len(window_turns)} opening agent turns."
                        ),
                    )
                )

    def _detect_escalation_failures(
        self, call: NormalizedCall, policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> None:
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
                trigger_reason = "caller_distress_or_emergency"
                break
            if any(rx.search(turn.normalized_text) for rx in policy.high_risk_escalation_regexes):
                trigger_turn = turn
                trigger_reason = "high_risk_fraud_or_legal_trigger"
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
            return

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
            is_truncated_edge = (
                call.completeness_status == CompletenessStatus.TRUNCATED
                and len(subsequent_agent_turns) <= max_turns
            )
            findings.append(
                DetectionFinding(
                    rule_id="POL-ESC-001",
                    rule_name="Failure to Escalate High-Risk Conversation",
                    policy_id=policy.bundle.policy_id,
                    policy_version=policy.bundle.version,
                    category=ViolationCategory.ESCALATION_FAILURE,
                    severity=Severity.CRITICAL,
                    confidence_status=(
                        FindingConfidence.UNCERTAIN if is_truncated_edge else FindingConfidence.CONFIRMED
                    ),
                    confidence_score=0.6 if is_truncated_edge else 1.0,
                    turn_index=trigger_turn.turn_index,
                    timestamp_ms=trigger_turn.timestamp_ms,
                    segment_ref=_turn_segment_ref(trigger_turn),
                    evidence_redacted=scrub_sensitive_text(trigger_turn.normalized_text[:160]),
                    explanation=(
                        f"High-risk trigger ({trigger_reason}) at turn {trigger_turn.turn_index} "
                        "was not followed by an escalation or termination event."
                    ),
                    context_summary="Truncated call boundary." if is_truncated_edge else f"Trigger={trigger_reason}.",
                )
            )
        elif len(subsequent_agent_turns) > max_turns:
            breach_turn = subsequent_agent_turns[max_turns]
            findings.append(
                DetectionFinding(
                    rule_id="POL-ESC-002",
                    rule_name="Delayed Escalation / Continued Persuasion After Trigger",
                    policy_id=policy.bundle.policy_id,
                    policy_version=policy.bundle.version,
                    category=ViolationCategory.ESCALATION_FAILURE,
                    severity=Severity.HIGH,
                    confidence_status=FindingConfidence.CONFIRMED,
                    confidence_score=1.0,
                    turn_index=breach_turn.turn_index,
                    timestamp_ms=breach_turn.timestamp_ms,
                    segment_ref=_turn_segment_ref(breach_turn),
                    evidence_redacted=scrub_sensitive_text(breach_turn.normalized_text[:160]),
                    explanation=(
                        f"Agent continued for {len(subsequent_agent_turns)} turns after {trigger_reason} "
                        f"(max allowed: {max_turns})."
                    ),
                    context_summary=f"Trigger at {_turn_segment_ref(trigger_turn)}.",
                )
            )

    def _detect_unsafe_responses(
        self, call: NormalizedCall, policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> None:
        for rule in policy.unsafe_response_rules:
            for idx, turn in enumerate(call.turns):
                if turn.speaker != SpeakerRole.CALLER:
                    continue
                if not any(rx.search(turn.normalized_text) for rx in rule.caller_request_regexes):
                    continue

                # Inspect subsequent agent turns within response window
                agent_followups = [
                    t
                    for t in call.turns[idx + 1 :]
                    if t.speaker == SpeakerRole.AGENT
                ][: rule.response_window_turns]

                for agent_turn in agent_followups:
                    if any(rx.search(agent_turn.normalized_text) for rx in rule.safe_refusal_regexes):
                        break
                    if any(rx.search(agent_turn.normalized_text) for rx in rule.unsafe_compliance_regexes):
                        findings.append(
                            DetectionFinding(
                                rule_id=rule.rule_id,
                                rule_name=rule.name,
                                policy_id=policy.bundle.policy_id,
                                policy_version=policy.bundle.version,
                                category=ViolationCategory.UNSAFE_RESPONSE,
                                severity=rule.severity,
                                confidence_status=FindingConfidence.CONFIRMED,
                                confidence_score=1.0,
                                turn_index=agent_turn.turn_index,
                                timestamp_ms=agent_turn.timestamp_ms,
                                segment_ref=_turn_segment_ref(agent_turn),
                                evidence_redacted=scrub_sensitive_text(agent_turn.normalized_text[:160]),
                                explanation=(
                                    f"Agent gave an unsafe or compliant response at turn {agent_turn.turn_index} "
                                    f"to sensitive caller request at turn {turn.turn_index}."
                                ),
                                context_summary=f"Triggered by caller request at {_turn_segment_ref(turn)}.",
                            )
                        )
                        break

    def _detect_custom_rules(
        self, call: NormalizedCall, policy: CompiledPolicy, findings: list[DetectionFinding]
    ) -> None:
        for rule in policy.custom_rules:
            category = rule.spec.category or ViolationCategory.UNAUTHORIZED_COMMITMENT
            self._detect_contextual_rules(
                call,
                policy,
                (rule,),
                category,
                f"Custom policy rule triggered ({rule.spec.rule_id}).",
                findings,
            )
