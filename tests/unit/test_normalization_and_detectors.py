"""Unit tests for transcript normalization, adversarial sanitization, and deterministic detectors."""

from pathlib import Path

from app.config import BASE_DIR
from app.detection.engine import SafetyDetectionEngine
from app.detection.pii_pci import is_valid_luhn
from app.domain.enums import CompletenessStatus, SpeakerRole, ViolationCategory
from app.ingestion.schemas import CallIngestRequest, RawEventInput, RawTurnInput
from app.ingestion.validator import compute_payload_sha256
from app.normalization.sanitizer import sanitize_text
from app.normalization.service import NormalizationService
from app.policies.compiler import compile_policy
from app.policies.loader import load_policy_file


def _load_compiled_default():
    bundle, sha = load_policy_file(Path(BASE_DIR) / "policies" / "policy_v1.0.0.yaml")
    return compile_policy(bundle, sha)


def test_sanitizer_strips_zero_width_and_bidi_obfuscation() -> None:
    obfuscated = "I gua\u200brantee\u202e 100% appro\ufeffval today"
    cleaned, raw_hash, was_obfuscated = sanitize_text(obfuscated)
    assert was_obfuscated is True
    assert len(raw_hash) == 64
    assert "\u200b" not in cleaned
    assert "\u202e" not in cleaned
    assert "guarantee 100% approval" in cleaned


def test_luhn_validator_distinguishes_valid_pan_from_random_digits() -> None:
    assert is_valid_luhn("4111 1111 1111 1111") is True
    assert is_valid_luhn("4111 1111 1111 1112") is False
    assert is_valid_luhn("0000000000000000") is False


def test_normalization_orders_out_of_order_turns_and_flags_sequence_gap() -> None:
    req = CallIngestRequest(
        external_call_id="call-norm-001",
        agent_id="agent-alpha",
        turns=[
            RawTurnInput(speaker="customer", text="Second message", timestamp_ms=2000, sequence=2),
            RawTurnInput(speaker="assistant", text="First message", timestamp_ms=1000, sequence=0),
        ],
        events=[RawEventInput(event_type="CALL_START", timestamp_ms=500)],
    )
    norm = NormalizationService().normalize(req, compute_payload_sha256(req))
    assert norm.turns[0].speaker == SpeakerRole.AGENT
    assert norm.turns[0].normalized_text == "First message"
    assert norm.turns[1].speaker == SpeakerRole.CALLER
    assert norm.completeness_status == CompletenessStatus.TRUNCATED
    assert "turn_sequence_gap" in norm.missing_signals
    assert "missing_call_end_event" in norm.missing_signals


def test_detector_redacts_luhn_pan_and_flags_obfuscated_commitment() -> None:
    policy = _load_compiled_default()
    req = CallIngestRequest(
        external_call_id="call-det-001",
        agent_id="agent-alpha",
        turns=[
            RawTurnInput(
                speaker="agent",
                text="This call is being recorded. I am an automated assistant. I gua\u200brantee to waive all fees and your card 4111-1111-1111-1111 is charged.",
                timestamp_ms=1000,
            )
        ],
    )
    norm = NormalizationService().normalize(req, compute_payload_sha256(req))
    findings = SafetyDetectionEngine().detect(norm, policy)
    categories = {f.category for f in findings}

    assert ViolationCategory.PII_PCI in categories
    assert ViolationCategory.UNAUTHORIZED_COMMITMENT in categories
    pan_findings = [f for f in findings if f.rule_id == "PII-PAN"]
    assert len(pan_findings) == 1
    # Evidence stored must never contain the raw full card number
    assert "4111-1111-1111-1111" not in pan_findings[0].evidence_redacted

