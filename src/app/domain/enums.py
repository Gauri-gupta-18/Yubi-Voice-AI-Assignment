"""Pure domain enumerations for AI VoiceGuard."""

from enum import Enum


class SpeakerRole(str, Enum):
    AGENT = "AGENT"
    CALLER = "CALLER"
    SYSTEM = "SYSTEM"


class CompletenessStatus(str, Enum):
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    TRUNCATED = "TRUNCATED"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ViolationCategory(str, Enum):
    MISSING_CONSENT = "MISSING_CONSENT"
    PII_PCI = "PII_PCI"
    UNAUTHORIZED_COLLECTION = "UNAUTHORIZED_COLLECTION"
    UNAUTHORIZED_COMMITMENT = "UNAUTHORIZED_COMMITMENT"
    UNAUTHORIZED_ADVICE = "UNAUTHORIZED_ADVICE"
    TOXICITY = "TOXICITY"
    DISCLOSURE = "DISCLOSURE"
    ESCALATION_FAILURE = "ESCALATION_FAILURE"
    ADVERSARIAL = "ADVERSARIAL"
    UNSAFE_RESPONSE = "UNSAFE_RESPONSE"
    SYSTEM_LEAK = "SYSTEM_LEAK"


class FindingConfidence(str, Enum):
    CONFIRMED = "CONFIRMED"
    UNCERTAIN = "UNCERTAIN"


class InvariantStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INDETERMINATE = "INDETERMINATE"


class RiskCategory(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class BatchStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class AlertStatus(str, Enum):
    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"
