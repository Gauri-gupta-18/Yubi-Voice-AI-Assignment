"""Automatic database initialization and sample evaluation dataset seeder.

Idempotently initializes schema, bootstraps versioned policies, and evaluates a
sample synthetic dataset (< 3s) so the dashboard and APIs start populated.
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
import sys
import time

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from app.alerting.service import AlertingService  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.detection.engine import SafetyDetectionEngine  # noqa: E402
from app.invariants.engine import InvariantVerificationEngine  # noqa: E402
from app.invariants.system_invariants import SystemInvariantVerifier  # noqa: E402
from app.main import configure_logging  # noqa: E402
from app.normalization.service import NormalizationService  # noqa: E402
from app.persistence.audit_chain import AuditLogService  # noqa: E402
from app.persistence.database import create_db_engine, create_session_factory, init_db  # noqa: E402
from app.persistence.models import CallModel  # noqa: E402
from app.pipeline.orchestrator import AuditPipelineOrchestrator  # noqa: E402
from app.policies.registry import PolicyRegistry  # noqa: E402
from app.scoring.calculator import RiskScoringEngine  # noqa: E402
from scripts.data_generator import iter_synthetic_dataset  # noqa: E402
from sqlalchemy import func, select  # noqa: E402


def bootstrap_and_seed(sample_count: int = 250, seed: int = 42) -> dict[str, object]:
    """Initialize DB, bootstrap policies, and seed sample evaluation records if DB is empty."""
    cfg = get_settings()
    configure_logging(cfg.log_level)
    logger = logging.getLogger("voiceguard.bootstrap")

    t0 = time.perf_counter()
    engine = create_db_engine(cfg)
    init_db(engine)
    session_factory = create_session_factory(engine)

    registry = PolicyRegistry(
        policies_dir=cfg.policies_dir,
        default_version=cfg.default_policy_version,
    )
    with session_factory() as session:
        registry.bootstrap(session)
        existing_calls = int(session.scalar(select(func.count(CallModel.id))) or 0)

    if existing_calls > 0:
        engine.dispose()
        summary = {
            "status": "already_initialized",
            "existing_calls": existing_calls,
            "elapsed_seconds": round(time.perf_counter() - t0, 3),
        }
        logger.info("database_already_seeded", extra=summary)
        return summary

    orchestrator = AuditPipelineOrchestrator(
        policy_registry=registry,
        normalizer=NormalizationService(),
        detector=SafetyDetectionEngine(),
        invariant_engine=InvariantVerificationEngine(),
        scorer=RiskScoringEngine(),
        audit_log_service=AuditLogService(),
        alerting_service=AlertingService(alert_categories=cfg.alert_risk_categories),
        system_verifier=SystemInvariantVerifier(),
    )

    with session_factory() as session:
        stream = (raw for _label, raw in iter_synthetic_dataset(sample_count, seed=seed))
        res = orchestrator.process_batch_stream(
            session,
            stream,
            total_records=sample_count,
            source_name="initial-sample-evaluation",
            chunk_size=125,
            actor="bootstrap-seeder",
        )

    engine.dispose()
    summary = {
        "status": "seeded",
        "sample_records": res["total_records"],
        "audited_calls": res["audited_count"],
        "duplicates_skipped": res["duplicate_count"],
        "quarantined_malformed": res["quarantined_count"],
        "total_violations": res["total_violations"],
        "invariant_failures": res["total_failed_invariants"],
        "elapsed_seconds": round(time.perf_counter() - t0, 3),
    }
    logger.info("sample_evaluation_seeded", extra=summary)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize DB and seed sample evaluation data.")
    parser.add_argument("--count", type=int, default=250)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    result = bootstrap_and_seed(sample_count=args.count, seed=args.seed)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

