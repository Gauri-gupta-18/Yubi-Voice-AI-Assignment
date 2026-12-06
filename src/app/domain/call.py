"""Core domain models for calls, normalized transcripts, and structured call events."""

from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field

from app.domain.enums import CompletenessStatus, SpeakerRole


class NormalizedTurn(BaseModel):
    """Canonicalized, sanitized conversation turn."""

    turn_index: int = Field(ge=0)
    speaker: SpeakerRole
    raw_text_hash: str
    normalized_text: str
    timestamp_ms: int | None = None
    asr_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    was_obfuscated: bool = False
    has_injection: bool = False


class NormalizedEvent(BaseModel):
    """Canonicalized structured call lifecycle or tool event."""

    event_index: int = Field(ge=0)
    event_type: str
    actor: SpeakerRole
    timestamp_ms: int | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class NormalizedCall(BaseModel):
    """Canonical call representation consumed by detectors and invariant verifiers."""

    external_call_id: str
    payload_sha256: str
    agent_id: str
    channel: str = "voice"
    started_at: datetime | None = None
    ended_at: datetime | None = None
    duration_seconds: int | None = None
    completeness_status: CompletenessStatus
    missing_signals: list[str] = Field(default_factory=list)
    was_obfuscated: bool = False
    turns: list[NormalizedTurn] = Field(default_factory=list)
    events: list[NormalizedEvent] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
