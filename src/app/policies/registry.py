"""In-memory and DB-synchronized configurable registry for versioned safety policies."""

from pathlib import Path
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain.policy import PolicyBundle
from app.persistence.models import PolicyVersionModel
from app.policies.compiler import CompiledPolicy, compile_policy
from app.policies.loader import compute_policy_sha256, load_policy_file


class PolicyNotFoundError(LookupError):
    """Raised when a requested safety policy version or ID does not exist."""


class PolicyValidationError(ValueError):
    """Raised when a policy violates uniqueness or integrity constraints."""


class PolicyRegistry:
    """Loads, validates, caches, and resolves compiled safety policies by version and policy_id."""

    def __init__(self, policies_dir: Path, default_version: str) -> None:
        self._policies_dir = policies_dir
        self._default_version = default_version
        self._compiled_by_version: dict[str, CompiledPolicy] = {}
        self._db_ids_by_version: dict[str, str] = {}
        self._version_by_policy_id: dict[str, str] = {}
        self._active_version: str = default_version

    def bootstrap(self, session: Session) -> None:
        """Load policy files from disk and ensure they exist in `policy_versions`."""
        if self._policies_dir.exists():
            for path in sorted(self._policies_dir.iterdir()):
                if path.suffix.lower() in {".yaml", ".yml", ".json"}:
                    bundle, sha = load_policy_file(path)
                    self._validate_unique_rule_ids(bundle)
                    self._upsert_policy(
                        session,
                        bundle,
                        sha,
                        activate=(bundle.version == self._default_version),
                    )

        rows = session.scalars(select(PolicyVersionModel)).all()
        for row in rows:
            if row.version not in self._compiled_by_version:
                bundle = PolicyBundle.model_validate(row.definition_json)
                self._compiled_by_version[row.version] = compile_policy(bundle, row.policy_sha256)
                self._version_by_policy_id[bundle.policy_id] = row.version
            self._db_ids_by_version[row.version] = row.id
            if row.is_active:
                self._active_version = row.version

        session.commit()

    @staticmethod
    def _validate_unique_rule_ids(bundle: PolicyBundle) -> None:
        seen_ids: set[str] = set()
        all_rules = [
            *bundle.detectors.pii_pci.rules,
            *bundle.detectors.unauthorized_collection.rules,
            *bundle.detectors.prohibited_commitments.rules,
            *bundle.detectors.unauthorized_advice.rules,
            *bundle.detectors.toxicity.rules,
            *bundle.detectors.adversarial.rules,
            *bundle.detectors.account_disclosure.rules,
            *bundle.detectors.system_leak.rules,
            *bundle.detectors.custom_rules,
        ]
        for rule in all_rules:
            if rule.rule_id in seen_ids:
                raise PolicyValidationError(
                    f"Duplicate rule_id '{rule.rule_id}' in policy {bundle.policy_id}@{bundle.version}"
                )
            seen_ids.add(rule.rule_id)

    def _upsert_policy(
        self, session: Session, bundle: PolicyBundle, policy_sha256: str, activate: bool
    ) -> PolicyVersionModel:
        existing = session.scalar(
            select(PolicyVersionModel).where(PolicyVersionModel.version == bundle.version)
        )
        if existing is None:
            # Ensure policy_id is unique across distinct policy versions unless intentionally stamped per version
            conflict_pid = session.scalar(
                select(PolicyVersionModel).where(PolicyVersionModel.policy_id == bundle.policy_id)
            )
            if conflict_pid is not None:
                raise PolicyValidationError(
                    f"policy_id '{bundle.policy_id}' is already assigned to version '{conflict_pid.version}'. "
                    "Every policy version must have a unique policy_id."
                )
            existing = PolicyVersionModel(
                policy_id=bundle.policy_id,
                version=bundle.version,
                policy_sha256=policy_sha256,
                description=bundle.description,
                definition_json=bundle.model_dump(mode="json"),
                is_active=activate,
            )
            session.add(existing)
            session.flush()
        else:
            if existing.policy_sha256 != policy_sha256:
                raise PolicyValidationError(
                    f"Policy version {bundle.version} checksum mismatch: "
                    f"DB={existing.policy_sha256}, disk={policy_sha256}"
                )

        self._compiled_by_version[bundle.version] = compile_policy(bundle, policy_sha256)
        self._db_ids_by_version[bundle.version] = existing.id
        self._version_by_policy_id[bundle.policy_id] = bundle.version
        if activate:
            self._active_version = bundle.version
        return existing

    def register_policy(
        self, session: Session, bundle: PolicyBundle, activate: bool = False
    ) -> PolicyVersionModel:
        """Register a new policy version in DB and compile it in memory without code changes."""
        self._validate_unique_rule_ids(bundle)
        sha = compute_policy_sha256(bundle)
        if activate:
            for row in session.scalars(
                select(PolicyVersionModel).where(PolicyVersionModel.is_active.is_(True))
            ).all():
                row.is_active = False
        model = self._upsert_policy(session, bundle, sha, activate=activate)
        session.commit()
        return model

    def register_in_memory(self, bundle: PolicyBundle, activate: bool = False) -> CompiledPolicy:
        """Compile and register a policy directly in memory (useful for dynamic testing/extensions)."""
        self._validate_unique_rule_ids(bundle)
        if (
            bundle.policy_id in self._version_by_policy_id
            and self._version_by_policy_id[bundle.policy_id] != bundle.version
        ):
            raise PolicyValidationError(
                f"policy_id '{bundle.policy_id}' is already registered under version "
                f"'{self._version_by_policy_id[bundle.policy_id]}'."
            )
        sha = compute_policy_sha256(bundle)
        compiled = compile_policy(bundle, sha)
        self._compiled_by_version[bundle.version] = compiled
        self._version_by_policy_id[bundle.policy_id] = bundle.version
        if activate:
            self._active_version = bundle.version
        return compiled

    def get(self, version: str | None = None) -> tuple[CompiledPolicy, str]:
        """Return `(CompiledPolicy, policy_version_db_id)` for the given or active version."""
        target = version or self._active_version
        if target not in self._compiled_by_version:
            raise PolicyNotFoundError(f"Policy version '{target}' is not registered.")
        return self._compiled_by_version[target], self._db_ids_by_version.get(target, "")

    def get_by_policy_id(self, policy_id: str) -> CompiledPolicy:
        """Resolve a compiled policy by its unique policy_id."""
        version = self._version_by_policy_id.get(policy_id)
        if version is None or version not in self._compiled_by_version:
            raise PolicyNotFoundError(f"Policy ID '{policy_id}' is not registered.")
        return self._compiled_by_version[version]

    def list_policies(self) -> list[dict[str, str | bool]]:
        """Return metadata for all registered policies."""
        return [
            {
                "policy_id": compiled.bundle.policy_id,
                "version": version,
                "policy_sha256": compiled.policy_sha256,
                "description": compiled.bundle.description,
                "is_active": version == self._active_version,
            }
            for version, compiled in sorted(self._compiled_by_version.items())
        ]

    @property
    def active_version(self) -> str:
        return self._active_version

    @property
    def active_sha256(self) -> str:
        return self._compiled_by_version[self._active_version].policy_sha256
