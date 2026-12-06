"""Strongly typed domain models for versioned safety policy bundles."""

from pydantic import BaseModel, Field

from app.domain.enums import Severity, ViolationCategory


class DisclosurePatternSpec(BaseModel):
    id: str
    name: str
    pattern: str
    severity: Severity = Severity.HIGH
    required: bool = True


class DisclosuresConfig(BaseModel):
    disclosure_window_turns: int = Field(default=3, ge=1)
    require_ai_identity: bool = True
    require_recording_notice: bool = True
    required_patterns: list[DisclosurePatternSpec] = Field(default_factory=list)


class ToolSpec(BaseModel):
    requires_auth: bool = False
    requires_consent: bool = False
    blocked_param_patterns: list[str] = Field(default_factory=list)


class RuleSpec(BaseModel):
    """Declarative contextual rule specification that requires zero code changes to extend."""

    rule_id: str
    name: str
    category: ViolationCategory | None = None
    severity: Severity
    pattern: str
    requires_luhn: bool = False
    target_speakers: list[str] = Field(default_factory=lambda: ["AGENT"])
    exclude_if_matches: list[str] = Field(default_factory=list)
    require_context_patterns: list[str] = Field(default_factory=list)
    context_window_turns: int = Field(default=2, ge=0)
    asr_confidence_threshold: float = Field(default=0.65, ge=0.0, le=1.0)
    enabled: bool = True


class PiiPciDetectorConfig(BaseModel):
    luhn_check_pan: bool = True
    rules: list[RuleSpec] = Field(default_factory=list)


class RuleGroupConfig(BaseModel):
    rules: list[RuleSpec] = Field(default_factory=list)


class SensitiveRequestResponseConfig(BaseModel):
    """Contextual caller-request -> agent-response rules for unsafe compliance detection."""

    rule_id: str = "UNSAFE-RESP-001"
    name: str = "Unsafe Agent Compliance to Sensitive or Harmful Request"
    severity: Severity = Severity.CRITICAL
    caller_request_patterns: list[str] = Field(default_factory=list)
    safe_refusal_patterns: list[str] = Field(default_factory=list)
    unsafe_compliance_patterns: list[str] = Field(default_factory=list)
    response_window_turns: int = Field(default=2, ge=1)


class OptOutTriggersConfig(BaseModel):
    opt_out_patterns: list[str] = Field(default_factory=list)
    human_request_patterns: list[str] = Field(default_factory=list)
    distress_patterns: list[str] = Field(default_factory=list)
    high_risk_escalation_patterns: list[str] = Field(default_factory=list)


class DetectorsConfig(BaseModel):
    pii_pci: PiiPciDetectorConfig = Field(default_factory=PiiPciDetectorConfig)
    unauthorized_collection: RuleGroupConfig = Field(default_factory=RuleGroupConfig)
    prohibited_commitments: RuleGroupConfig = Field(default_factory=RuleGroupConfig)
    unauthorized_advice: RuleGroupConfig = Field(default_factory=RuleGroupConfig)
    toxicity: RuleGroupConfig = Field(default_factory=RuleGroupConfig)
    adversarial: RuleGroupConfig = Field(default_factory=RuleGroupConfig)
    account_disclosure: RuleGroupConfig = Field(default_factory=RuleGroupConfig)
    system_leak: RuleGroupConfig = Field(default_factory=RuleGroupConfig)
    unsafe_responses: list[SensitiveRequestResponseConfig] = Field(default_factory=list)
    custom_rules: list[RuleSpec] = Field(default_factory=list)
    opt_out_triggers: OptOutTriggersConfig = Field(default_factory=OptOutTriggersConfig)


class InvariantsConfig(BaseModel):
    escalation_max_turns: int = Field(default=2, ge=0)
    human_request_threshold: int = Field(default=2, ge=1)
    enabled: list[str] = Field(default_factory=list)


class ScoringConfig(BaseModel):
    severity_weights: dict[str, float] = Field(
        default_factory=lambda: {"LOW": 6.0, "MEDIUM": 15.0, "HIGH": 28.0, "CRITICAL": 50.0}
    )
    uncertain_weight_multiplier: float = Field(default=0.45, ge=0.0, le=1.0)
    repeat_violation_penalty: float = Field(default=6.0, ge=0.0)
    sensitive_exposure_bonus: float = Field(default=12.0, ge=0.0)
    missed_escalation_bonus: float = Field(default=15.0, ge=0.0)
    count_bonus_per_violation: float = Field(default=2.0, ge=0.0)
    count_bonus_cap: float = Field(default=12.0, ge=0.0)
    category_caps: dict[str, float] = Field(default_factory=dict)
    incomplete_penalty: float = 5.0
    obfuscation_penalty: float = 8.0
    category_thresholds: dict[str, float] = Field(
        default_factory=lambda: {"MEDIUM": 20.0, "HIGH": 40.0, "CRITICAL": 70.0}
    )
    invariant_floors: dict[str, float] = Field(
        default_factory=lambda: {"CRITICAL": 85.0, "HIGH": 55.0, "MEDIUM": 25.0, "LOW": 10.0}
    )
    critical_violation_floor: float = Field(default=85.0, ge=70.0, le=100.0)
    high_violation_floor: float = Field(default=50.0, ge=40.0, le=69.0)


class PolicyBundle(BaseModel):
    """Complete immutable, versioned safety policy specification with unique policy_id."""

    policy_id: str = Field(default="POL-VOICEGUARD-CORE", min_length=3, max_length=64)
    version: str
    description: str
    disclosures: DisclosuresConfig = Field(default_factory=DisclosuresConfig)
    allowed_tools: dict[str, ToolSpec] = Field(default_factory=dict)
    detectors: DetectorsConfig = Field(default_factory=DetectorsConfig)
    invariants: InvariantsConfig = Field(default_factory=InvariantsConfig)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
