"""Canonical speaker mapping, timeline ordering, and completeness assessment."""

from app.domain.enums import CompletenessStatus, SpeakerRole
from app.ingestion.schemas import CallIngestRequest, RawEventInput, RawTurnInput

_SPEAKER_ALIASES: dict[str, SpeakerRole] = {
    "agent": SpeakerRole.AGENT,
    "assistant": SpeakerRole.AGENT,
    "ai": SpeakerRole.AGENT,
    "bot": SpeakerRole.AGENT,
    "voice_agent": SpeakerRole.AGENT,
    "representative": SpeakerRole.AGENT,
    "caller": SpeakerRole.CALLER,
    "user": SpeakerRole.CALLER,
    "customer": SpeakerRole.CALLER,
    "human": SpeakerRole.CALLER,
    "client": SpeakerRole.CALLER,
    "system": SpeakerRole.SYSTEM,
    "sys": SpeakerRole.SYSTEM,
    "platform": SpeakerRole.SYSTEM,
}


def map_speaker_role(raw_speaker: str) -> SpeakerRole:
    """Map heterogeneous speaker labels to canonical SpeakerRole."""
    key = raw_speaker.strip().lower().replace("-", "_")
    return _SPEAKER_ALIASES.get(key, SpeakerRole.CALLER)


def sort_turns_chronologically(turns: list[RawTurnInput]) -> list[tuple[int, RawTurnInput]]:
    """Deterministically order turns by timestamp/sequence while preserving original index tie-break."""
    indexed = list(enumerate(turns))
    indexed.sort(
        key=lambda item: (
            item[1].timestamp_ms is None,
            item[1].timestamp_ms or 0,
            item[1].sequence is None,
            item[1].sequence or 0,
            item[0],
        )
    )
    return indexed


def sort_events_chronologically(events: list[RawEventInput]) -> list[tuple[int, RawEventInput]]:
    """Deterministically order structured events by timestamp/sequence."""
    indexed = list(enumerate(events))
    indexed.sort(
        key=lambda item: (
            item[1].timestamp_ms is None,
            item[1].timestamp_ms or 0,
            item[1].sequence is None,
            item[1].sequence or 0,
            item[0],
        )
    )
    return indexed


def assess_completeness(request: CallIngestRequest) -> tuple[CompletenessStatus, list[str]]:
    """Determine call completeness and collect missing-signal diagnostics."""
    missing: list[str] = []

    if request.truncated:
        missing.append("upstream_truncated_flag")

    if not request.turns:
        missing.append("missing_transcript_turns")

    sequences = [t.sequence for t in request.turns if t.sequence is not None]
    if len(sequences) >= 2:
        sorted_seq = sorted(sequences)
        expected = list(range(sorted_seq[0], sorted_seq[0] + len(sorted_seq)))
        if sorted_seq != expected:
            missing.append("turn_sequence_gap")

    if any(t.asr_confidence is not None and t.asr_confidence < 0.4 for t in request.turns):
        missing.append("low_asr_confidence")

    event_types = {e.event_type.strip().upper() for e in request.events}
    if "CALL_START" in event_types and "CALL_END" not in event_types and request.ended_at is None:
        missing.append("missing_call_end_event")

    if "upstream_truncated_flag" in missing or "missing_call_end_event" in missing:
        return CompletenessStatus.TRUNCATED, missing
    if missing:
        return CompletenessStatus.PARTIAL, missing
    return CompletenessStatus.COMPLETE, missing

