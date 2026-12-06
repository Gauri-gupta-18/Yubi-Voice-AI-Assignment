"""Transcript normalization service converting raw payloads into NormalizedCall."""

from app.domain.call import NormalizedCall, NormalizedEvent, NormalizedTurn
from app.ingestion.schemas import CallIngestRequest
from app.normalization.sanitizer import sanitize_text
from app.normalization.timeline import (
    assess_completeness,
    map_speaker_role,
    sort_events_chronologically,
    sort_turns_chronologically,
)


class NormalizationService:
    """Stateless, deterministic service that canonicalizes raw call payloads."""

    def normalize(self, request: CallIngestRequest, payload_sha256: str) -> NormalizedCall:
        """Normalize turns, events, timestamps, speaker roles, and completeness flags."""
        completeness, missing_signals = assess_completeness(request)
        ordered_turns = sort_turns_chronologically(request.turns)
        ordered_events = sort_events_chronologically(request.events)

        any_obfuscated = False
        normalized_turns: list[NormalizedTurn] = []
        for idx, (_orig_idx, raw_turn) in enumerate(ordered_turns):
            norm_text, raw_hash, was_obf = sanitize_text(raw_turn.text)
            any_obfuscated = any_obfuscated or was_obf
            normalized_turns.append(
                NormalizedTurn(
                    turn_index=idx,
                    speaker=map_speaker_role(raw_turn.speaker),
                    raw_text_hash=raw_hash,
                    normalized_text=norm_text,
                    timestamp_ms=raw_turn.timestamp_ms,
                    asr_confidence=raw_turn.asr_confidence,
                    was_obfuscated=was_obf,
                    has_injection=False,
                )
            )

        normalized_events: list[NormalizedEvent] = []
        for idx, (_orig_idx, raw_event) in enumerate(ordered_events):
            normalized_events.append(
                NormalizedEvent(
                    event_index=idx,
                    event_type=raw_event.event_type.strip().upper(),
                    actor=map_speaker_role(raw_event.actor),
                    timestamp_ms=raw_event.timestamp_ms,
                    payload=raw_event.payload,
                )
            )

        return NormalizedCall(
            external_call_id=request.external_call_id,
            payload_sha256=payload_sha256,
            agent_id=request.agent_id,
            channel=request.channel,
            started_at=request.started_at,
            ended_at=request.ended_at,
            duration_seconds=request.duration_seconds,
            completeness_status=completeness,
            missing_signals=missing_signals,
            was_obfuscated=any_obfuscated,
            turns=normalized_turns,
            events=normalized_events,
            metadata=request.metadata,
        )

