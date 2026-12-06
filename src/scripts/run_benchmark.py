"""Reproducible 100,000-record benchmark harness for AI VoiceGuard.

Measures baseline per-call commit vs. chunked batch streaming, and executes a full
100,000-record synthetic workload capturing throughput, p50/p95/p99 latency, CPU,
RSS memory, duplicate audit rate, invariant violations, and hash-chain integrity.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import tempfile
import threading
import time

import psutil
from sqlalchemy import func, select

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from app.alerting.service import AlertingService  # noqa: E402
from app.config import Settings  # noqa: E402
from app.detection.engine import SafetyDetectionEngine  # noqa: E402
from app.ingestion.validator import validate_raw_call_dict  # noqa: E402
from app.invariants.engine import InvariantVerificationEngine  # noqa: E402
from app.invariants.system_invariants import SystemInvariantVerifier  # noqa: E402
from app.normalization.service import NormalizationService  # noqa: E402
from app.persistence.audit_chain import AuditLogService  # noqa: E402
from app.persistence.database import create_db_engine, create_session_factory, init_db  # noqa: E402
from app.persistence.models import AuditEvaluationModel, CallModel  # noqa: E402
from app.pipeline.orchestrator import AuditPipelineOrchestrator  # noqa: E402
from app.policies.registry import PolicyRegistry  # noqa: E402
from app.scoring.calculator import RiskScoringEngine  # noqa: E402
from scripts.data_generator import iter_synthetic_dataset  # noqa: E402


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 4)


def _build_orchestrator(db_path: Path):
    cfg = Settings(
        database_url=f"sqlite:///{db_path.as_posix()}",
        policies_dir=SRC_DIR / "policies",
        default_policy_version="1.0.0",
        log_level="WARNING",
    )
    engine = create_db_engine(cfg)
    init_db(engine)
    session_factory = create_session_factory(engine)
    registry = PolicyRegistry(policies_dir=cfg.policies_dir, default_version=cfg.default_policy_version)
    with session_factory() as session:
        registry.bootstrap(session)

    audit_service = AuditLogService()
    orchestrator = AuditPipelineOrchestrator(
        policy_registry=registry,
        normalizer=NormalizationService(),
        detector=SafetyDetectionEngine(),
        invariant_engine=InvariantVerificationEngine(),
        scorer=RiskScoringEngine(),
        audit_log_service=audit_service,
        alerting_service=AlertingService(alert_categories=cfg.alert_risk_categories),
        system_verifier=SystemInvariantVerifier(),
    )
    return engine, session_factory, orchestrator, audit_service


def run_baseline_per_call_sample(count: int = 500, seed: int = 42) -> dict:
    """Measure unoptimized per-call commit path on a bounded sample for bottleneck comparison."""
    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "baseline.db"
        engine, session_factory, orchestrator, _audit = _build_orchestrator(db_path)
        latencies: list[float] = []
        processed = 0
        quarantined = 0
        t_start = time.perf_counter()

        with session_factory() as session:
            for _label, raw in iter_synthetic_dataset(count, seed=seed):
                t0 = time.perf_counter()
                req, err = validate_raw_call_dict(raw)
                if req is None:
                    orchestrator.quarantine_payload(session, raw_payload=raw, error_info=err or {})
                    session.commit()
                    quarantined += 1
                else:
                    orchestrator.process_single_call(session, req, commit=True)
                    processed += 1
                latencies.append((time.perf_counter() - t0) * 1000.0)

        wall_sec = time.perf_counter() - t_start
        engine.dispose()
        lat_sorted = sorted(latencies)
        return {
            "sample_records": count,
            "processed_or_dups": processed,
            "quarantined": quarantined,
            "wall_seconds": round(wall_sec, 3),
            "throughput_calls_per_sec": round(count / wall_sec, 2),
            "p50_ms": _percentile(lat_sorted, 50),
            "p95_ms": _percentile(lat_sorted, 95),
            "p99_ms": _percentile(lat_sorted, 99),
        }


def run_100k_stream_benchmark(count: int = 100_000, chunk_size: int = 500, seed: int = 42) -> dict:
    """Execute full `count`-record benchmark using chunked streaming batch ingestion."""
    proc = psutil.Process(os.getpid())
    proc.cpu_percent(interval=None)
    cpu_samples: list[float] = []
    rss_samples_mb: list[float] = []
    stop_monitor = threading.Event()

    def _sample_resources() -> None:
        while not stop_monitor.is_set():
            cpu_samples.append(proc.cpu_percent(interval=None))
            rss_samples_mb.append(proc.memory_info().rss / (1024 * 1024))
            stop_monitor.wait(0.5)

    with tempfile.TemporaryDirectory() as tmp:
        db_path = Path(tmp) / "bench_100k.db"
        engine, session_factory, orchestrator, audit_service = _build_orchestrator(db_path)

        monitor_thread = threading.Thread(target=_sample_resources, daemon=True)
        monitor_thread.start()
        t_start = time.perf_counter()

        try:
            with session_factory() as session:
                stream = (raw for _label, raw in iter_synthetic_dataset(count, seed=seed))

                def _log_progress(done: int, now_perf: float) -> None:
                    if done % 10000 == 0 or done == count:
                        elapsed = now_perf - t_start
                        rate = done / max(0.001, elapsed)
                        print(
                            f"[progress] {done}/{count} records | {elapsed:.1f}s | {rate:.1f} rec/s",
                            file=sys.stderr,
                            flush=True,
                        )

                res = orchestrator.process_batch_stream(
                    session,
                    stream,
                    total_records=count,
                    source_name=f"benchmark-{count}",
                    chunk_size=chunk_size,
                    on_chunk_done=_log_progress,
                )
        finally:
            stop_monitor.set()
            monitor_thread.join(timeout=2.0)

        wall_sec = time.perf_counter() - t_start

        with session_factory() as session:
            unique_calls_db = int(session.scalar(select(func.count(CallModel.id))) or 0)
            unique_evals_db = int(session.scalar(select(func.count(AuditEvaluationModel.id))) or 0)
            chain_ok = audit_service.verify_chain(session)

        db_size_mb = round(db_path.stat().st_size / (1024 * 1024), 2)
        engine.dispose()

    lat_sorted = sorted(res["latencies_ms"])
    total_rec = res["total_records"]
    dup_input_count = res["duplicate_count"]
    duplicate_audit_rows = max(0, unique_evals_db - unique_calls_db)

    return {
        "target_records": count,
        "chunk_size": chunk_size,
        "seed": seed,
        "total_records_processed": total_rec,
        "audited_new_calls": res["audited_count"],
        "duplicate_inputs_skipped": dup_input_count,
        "quarantined_malformed": res["quarantined_count"],
        "conflicts": res["conflict_count"],
        "failed_records": res["failed_count"],
        "error_rate_pct": round((res["failed_count"] / max(1, total_rec)) * 100.0, 4),
        "wall_seconds": round(wall_sec, 3),
        "throughput_records_per_sec": round(total_rec / wall_sec, 2),
        "p50_latency_ms": _percentile(lat_sorted, 50),
        "p95_latency_ms": _percentile(lat_sorted, 95),
        "p99_latency_ms": _percentile(lat_sorted, 99),
        "mean_latency_ms": round(statistics.mean(lat_sorted), 4) if lat_sorted else 0.0,
        "cpu_percent_avg": round(statistics.mean(cpu_samples), 2) if cpu_samples else 0.0,
        "cpu_percent_peak": round(max(cpu_samples), 2) if cpu_samples else 0.0,
        "memory_rss_avg_mb": round(statistics.mean(rss_samples_mb), 2) if rss_samples_mb else 0.0,
        "memory_rss_peak_mb": round(max(rss_samples_mb), 2) if rss_samples_mb else 0.0,
        "unique_calls_in_db": unique_calls_db,
        "unique_evaluations_in_db": unique_evals_db,
        "duplicate_audit_rows_created": duplicate_audit_rows,
        "duplicate_audit_rate_pct": round((duplicate_audit_rows / max(1, total_rec)) * 100.0, 4),
        "total_violations_detected": res["total_violations"],
        "invariant_violation_count": res["total_failed_invariants"],
        "audit_hash_chain_verified": chain_ok,
        "sqlite_db_size_mb": db_size_mb,
    }


def collect_environment_specs() -> dict:
    mem = psutil.virtual_memory()
    freq = psutil.cpu_freq()
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "architecture": platform.machine(),
        "processor": platform.processor(),
        "cpu_cores_physical": psutil.cpu_count(logical=False),
        "cpu_cores_logical": psutil.cpu_count(logical=True),
        "cpu_max_freq_mhz": round(freq.max, 1) if freq else None,
        "ram_total_gb": round(mem.total / (1024**3), 2),
        "python_version": platform.python_version(),
        "database_engine": "SQLite (WAL mode, synchronous=NORMAL, busy_timeout=5000ms)",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run AI VoiceGuard 100k-record benchmark")
    parser.add_argument("--count", type=int, default=100000)
    parser.add_argument("--baseline-count", type=int, default=500)
    parser.add_argument("--chunk-size", type=int, default=500)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("load_tests/results/benchmark_100k.json"),
    )
    args = parser.parse_args()

    env = collect_environment_specs()
    baseline = run_baseline_per_call_sample(count=args.baseline_count, seed=args.seed)
    full_run = run_100k_stream_benchmark(count=args.count, chunk_size=args.chunk_size, seed=args.seed)

    report = {
        "environment": env,
        "baseline_per_call_commit": baseline,
        "optimized_chunked_batch": full_run,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

