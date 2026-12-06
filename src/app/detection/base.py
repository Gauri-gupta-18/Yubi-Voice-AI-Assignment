"""Pluggable detector protocol so new contextual detectors can be registered cleanly."""

from typing import Protocol

from app.domain.audit import DetectionFinding
from app.domain.call import NormalizedCall
from app.policies.compiler import CompiledPolicy


class DetectorPlugin(Protocol):
    """Protocol for custom deterministic safety detector plugins."""

    name: str

    def detect(self, call: NormalizedCall, policy: CompiledPolicy) -> list[DetectionFinding]:
        """Analyze a normalized call under a compiled policy and return findings."""
        ...

