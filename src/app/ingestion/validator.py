"""Boundary payload hashing and structural validation helpers."""

import hashlib
import json
from typing import Any
from pydantic import ValidationError

from app.ingestion.schemas import CallIngestRequest


def compute_payload_sha256(payload: dict[str, Any] | CallIngestRequest) -> str:
    """Compute a deterministic SHA-256 hash over canonical JSON payload fields."""
    if isinstance(payload, CallIngestRequest):
        data = payload.model_dump(mode="json", exclude={"policy_version"})
    else:
        data = {k: v for k, v in payload.items() if k != "policy_version"}
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_raw_call_dict(raw_payload: dict[str, Any]) -> tuple[CallIngestRequest | None, dict[str, Any] | None]:
    """Validate an untrusted call dict against CallIngestRequest.

    Returns `(validated_request, None)` on success, or `(None, error_info)` on failure.
    """
    try:
        validated = CallIngestRequest.model_validate(raw_payload)
        return validated, None
    except ValidationError as exc:
        errors = [
            {
                "loc": ".".join(str(part) for part in err.get("loc", ())),
                "msg": err.get("msg", "Invalid field"),
                "type": err.get("type", "validation_error"),
            }
            for err in exc.errors()
        ]
        return None, {"error_code": "SCHEMA_VALIDATION_ERROR", "errors": errors}
    except Exception as exc:  # noqa: BLE001
        return None, {"error_code": "UNEXPECTED_VALIDATION_ERROR", "errors": [{"msg": str(exc)}]}
