"""Load and cryptographically hash versioned policy definitions."""

import hashlib
import json
from pathlib import Path
from typing import Any
import yaml

from app.domain.policy import PolicyBundle


def compute_policy_sha256(bundle: PolicyBundle) -> str:
    """Return deterministic SHA-256 checksum over canonical policy JSON."""
    canonical = json.dumps(
        bundle.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_policy_file(path: Path) -> tuple[PolicyBundle, str]:
    """Parse a YAML or JSON policy file into a validated PolicyBundle and SHA-256."""
    raw_text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".yaml", ".yml"}:
        data: dict[str, Any] = yaml.safe_load(raw_text) or {}
    elif path.suffix.lower() == ".json":
        data = json.loads(raw_text)
    else:
        raise ValueError(f"Unsupported policy file extension: {path.suffix}")

    bundle = PolicyBundle.model_validate(data)
    return bundle, compute_policy_sha256(bundle)

