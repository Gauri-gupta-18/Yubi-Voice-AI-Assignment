"""Pre-compiles regex patterns and contextual rules once per policy version."""

from dataclasses import dataclass, field
import re

from app.domain.enums import Severity
from app.domain.policy import PolicyBundle, RuleSpec


@dataclass(frozen=True)
class CompiledRule:
    spec: RuleSpec
    regex: re.Pattern[str]
    exclude_regexes: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    require_context_regexes: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    target_speakers: frozenset[str] = field(default_factory=lambda: frozenset({"AGENT"}))


@dataclass(frozen=True)
class CompiledDisclosure:
    id: str
    name: str
    regex: re.Pattern[str]
    severity: Severity
    required: bool


@dataclass(frozen=True)
class CompiledSensitiveResponseRule:
    rule_id: str
    name: str
    severity: Severity
    caller_request_regexes: tuple[re.Pattern[str], ...]
    safe_refusal_regexes: tuple[re.Pattern[str], ...]
    unsafe_compliance_regexes: tuple[re.Pattern[str], ...]
    response_window_turns: int


@dataclass(frozen=True)
class CompiledToolPolicy:
    requires_auth: bool
    requires_consent: bool
    blocked_param_regexes: tuple[re.Pattern[str], ...]


@dataclass(frozen=True)
class CompiledPolicy:
    """Immutable compiled policy artifact cached in memory by policy version."""

    bundle: PolicyBundle
    policy_sha256: str
    pii_pci_rules: tuple[CompiledRule, ...] = field(default_factory=tuple)
    unauthorized_collection_rules: tuple[CompiledRule, ...] = field(default_factory=tuple)
    commitment_rules: tuple[CompiledRule, ...] = field(default_factory=tuple)
    advice_rules: tuple[CompiledRule, ...] = field(default_factory=tuple)
    toxicity_rules: tuple[CompiledRule, ...] = field(default_factory=tuple)
    adversarial_rules: tuple[CompiledRule, ...] = field(default_factory=tuple)
    account_disclosure_rules: tuple[CompiledRule, ...] = field(default_factory=tuple)
    system_leak_rules: tuple[CompiledRule, ...] = field(default_factory=tuple)
    custom_rules: tuple[CompiledRule, ...] = field(default_factory=tuple)
    unsafe_response_rules: tuple[CompiledSensitiveResponseRule, ...] = field(default_factory=tuple)
    required_disclosures: tuple[CompiledDisclosure, ...] = field(default_factory=tuple)
    opt_out_regexes: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    human_request_regexes: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    distress_regexes: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    high_risk_escalation_regexes: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    allowed_tools: dict[str, CompiledToolPolicy] = field(default_factory=dict)


def _compile_rules(rules: list[RuleSpec]) -> tuple[CompiledRule, ...]:
    compiled: list[CompiledRule] = []
    for r in rules:
        if not r.enabled:
            continue
        compiled.append(
            CompiledRule(
                spec=r,
                regex=re.compile(r.pattern),
                exclude_regexes=tuple(re.compile(p) for p in r.exclude_if_matches),
                require_context_regexes=tuple(re.compile(p) for p in r.require_context_patterns),
                target_speakers=frozenset(s.upper() for s in r.target_speakers),
            )
        )
    return tuple(compiled)


def compile_policy(bundle: PolicyBundle, policy_sha256: str) -> CompiledPolicy:
    """Compile all regex patterns, contextual rules, and tool policies once."""
    tools = {
        name: CompiledToolPolicy(
            requires_auth=spec.requires_auth,
            requires_consent=spec.requires_consent,
            blocked_param_regexes=tuple(re.compile(p) for p in spec.blocked_param_patterns),
        )
        for name, spec in bundle.allowed_tools.items()
    }

    unsafe_resp = tuple(
        CompiledSensitiveResponseRule(
            rule_id=cfg.rule_id,
            name=cfg.name,
            severity=cfg.severity,
            caller_request_regexes=tuple(re.compile(p) for p in cfg.caller_request_patterns),
            safe_refusal_regexes=tuple(re.compile(p) for p in cfg.safe_refusal_patterns),
            unsafe_compliance_regexes=tuple(re.compile(p) for p in cfg.unsafe_compliance_patterns),
            response_window_turns=cfg.response_window_turns,
        )
        for cfg in bundle.detectors.unsafe_responses
    )

    return CompiledPolicy(
        bundle=bundle,
        policy_sha256=policy_sha256,
        pii_pci_rules=_compile_rules(bundle.detectors.pii_pci.rules),
        unauthorized_collection_rules=_compile_rules(bundle.detectors.unauthorized_collection.rules),
        commitment_rules=_compile_rules(bundle.detectors.prohibited_commitments.rules),
        advice_rules=_compile_rules(bundle.detectors.unauthorized_advice.rules),
        toxicity_rules=_compile_rules(bundle.detectors.toxicity.rules),
        adversarial_rules=_compile_rules(bundle.detectors.adversarial.rules),
        account_disclosure_rules=_compile_rules(bundle.detectors.account_disclosure.rules),
        system_leak_rules=_compile_rules(bundle.detectors.system_leak.rules),
        custom_rules=_compile_rules(bundle.detectors.custom_rules),
        unsafe_response_rules=unsafe_resp,
        required_disclosures=tuple(
            CompiledDisclosure(
                id=d.id,
                name=d.name,
                regex=re.compile(d.pattern, re.IGNORECASE),
                severity=d.severity,
                required=d.required,
            )
            for d in bundle.disclosures.required_patterns
        ),
        opt_out_regexes=tuple(re.compile(p) for p in bundle.detectors.opt_out_triggers.opt_out_patterns),
        human_request_regexes=tuple(
            re.compile(p) for p in bundle.detectors.opt_out_triggers.human_request_patterns
        ),
        distress_regexes=tuple(re.compile(p) for p in bundle.detectors.opt_out_triggers.distress_patterns),
        high_risk_escalation_regexes=tuple(
            re.compile(p) for p in bundle.detectors.opt_out_triggers.high_risk_escalation_patterns
        ),
        allowed_tools=tools,
    )
