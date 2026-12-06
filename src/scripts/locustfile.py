"""Locust load-testing suite simulating concurrent ingestion, batch uploads, duplicates, and dashboard reads."""

from __future__ import annotations

import itertools
import random
import sys
from pathlib import Path

from locust import HttpUser, between, task

# Allow importing load_tests.data_generator when run via `locust -f load_tests/locustfile.py`
SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from scripts.data_generator import generate_synthetic_call  # noqa: E402

_SEQ = itertools.count(1)


class VoiceGuardIngestionUser(HttpUser):
    """Simulates concurrent voice-agent platforms submitting single calls, duplicates, malformed inputs, and batches."""

    wait_time = between(0.05, 0.25)

    def on_start(self) -> None:
        self.rng = random.Random(next(_SEQ) * 1009)
        self.prior_pool: list[dict] = []

    @task(6)
    def ingest_single_call(self) -> None:
        idx = next(_SEQ)
        label, payload = generate_synthetic_call(idx, self.rng, prior_valid_pool=self.prior_pool)
        with self.client.post(
            "/api/v1/calls/ingest",
            json=payload,
            name=f"/api/v1/calls/ingest [{label}]",
            catch_response=True,
        ) as resp:
            if label == "malformed":
                if resp.status_code == 422:
                    resp.success()
                else:
                    resp.failure(f"Expected 422 for malformed, got {resp.status_code}")
            elif resp.status_code in {200, 201}:
                resp.success()
            else:
                resp.failure(f"Unexpected status {resp.status_code}: {resp.text[:200]}")

    @task(2)
    def ingest_batch_chunk(self) -> None:
        chunk = []
        for _ in range(25):
            idx = next(_SEQ)
            _label, payload = generate_synthetic_call(idx, self.rng, prior_valid_pool=self.prior_pool)
            chunk.append(payload)
        self.client.post(
            "/api/v1/calls/batch",
            json={"source_name": "locust-batch", "calls": chunk},
            name="/api/v1/calls/batch [25-calls]",
        )


class VoiceGuardDashboardUser(HttpUser):
    """Simulates security analysts polling overview metrics, calls, violations, and audit trails."""

    wait_time = between(0.2, 0.8)

    @task(3)
    def fetch_metrics(self) -> None:
        self.client.get("/api/v1/metrics", name="/api/v1/metrics")

    @task(2)
    def list_calls(self) -> None:
        self.client.get("/api/v1/calls?page=1&page_size=20", name="/api/v1/calls")

    @task(2)
    def list_violations(self) -> None:
        self.client.get("/api/v1/violations?page=1&page_size=20", name="/api/v1/violations")

    @task(1)
    def list_audits(self) -> None:
        self.client.get("/api/v1/audits?page=1&page_size=20", name="/api/v1/audits")

    @task(1)
    def system_status(self) -> None:
        self.client.get("/api/v1/system/status", name="/api/v1/system/status")

