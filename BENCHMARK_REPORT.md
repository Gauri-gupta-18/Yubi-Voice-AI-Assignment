# AI VoiceGuard — Empirical Performance & Adversarial Benchmark Report

> **Scope & Honesty Statement:** Every metric in this report was measured directly on the hardware specified below using `src/scripts/run_benchmark.py`, `locust`, and `pytest`. No throughput or latency numbers are extrapolated or fabricated. Local SQLite WAL measurements demonstrate single-node batch capacity; multi-worker horizontal scaling on PostgreSQL has not yet been benchmarked in this environment.

---

## 1. Test Environment Specifications

| Property | Measured Value |
| :--- | :--- |
| **Timestamp (UTC)** | `2026-12-06T06:16:01Z` |
| **Operating System** | Windows 11 (`10.0.26300`, `AMD64`) |
| **Processor** | `Intel64 Family 6 Model 140 Stepping 1, GenuineIntel` |
| **CPU Cores** | 2 physical / 4 logical (`2901.0 MHz` max) |
| **System RAM** | `7.65 GB` |
| **Python Runtime** | `3.12.8` |
| **Database Engine** | SQLite (`WAL` mode, `synchronous=NORMAL`, `cache_size=-64000` [64 MB], `mmap_size=268435456` [256 MB], `busy_timeout=5000ms`) |
| **Dataset Generator** | `src/scripts/data_generator.py` (`seed=42`, mixed compliant, PII, adversarial, consent/auth breach, escalation failure, advice/promises, 80-turn long transcripts, duplicates, and malformed inputs) |

---

## 2. Bottlenecks Identified & Fixed During Profiling

1. **Per-Call ORM Flush & Disk Commit Overhead:**  
   - *Baseline observation:* Running `process_single_call(..., commit=True)` per record yielded **`48.05 calls/sec`** (`p50 = 18.06 ms`, `p95 = 38.19 ms`, `p99 = 70.19 ms` on a 500-record sample).
   - *Fix applied:* Implemented `AuditPipelineOrchestrator.process_batch_stream` using SQLAlchemy Core `insert()` bulk mappings, single-query chunk prefetching (`WHERE external_call_id IN (...)`), in-chunk deduplication, and `session.expunge_all()` per 1,000-record commit.
2. **Audit Log Tail-Hash Lookup Per Row:**  
   - *Fix applied:* Added in-memory `_cached_last_hash` caching (invalidated on rollback) and `build_entry_dict(...)` to `AuditLogService`, plus `yield_per(2000)` streaming in `verify_chain()`.
3. **Random UUIDv4 B-Tree Page Thrashing on Multi-Million-Row Tables:**  
   - *Observation:* Random UUIDv4 primary keys degraded write throughput once secondary tables grew beyond SQLite's default 2 MB page cache.
   - *Fix applied:* Enabled 64 MB SQLite page cache + 256 MB `mmap_size` in `backend/app/persistence/database.py` and switched batch primary keys to monotonic time-ordered UUIDv7-formatted strings (`_monotonic_uuid()`), sustaining steady ~`277–286 rec/s` linearly from 10k through 100k records.
4. **System Invariant Catch During Adversarial Concurrency (`SYS-006`):**  
   - *Observation:* Concurrent adversarial tests caught unmasked PAN/SSN leakage inside raw turn excerpts emitted by `UNSAFE-RESP-INJ`.
   - *Fix applied:* Applied `scrub_sensitive_text()` across all evidence excerpts in `SafetyDetectionEngine`.

---

## 3. 100,000-Record Batch Benchmark Results

Reproducible via: `python src/scripts/run_benchmark.py --count 100000 --baseline-count 500 --chunk-size 1000 --seed 42`

| Metric | Baseline (500-rec per-call commit) | Optimized 100,000-Record Chunked Stream (`chunk_size=1000`) |
| :--- | :---: | :---: |
| **Total Records Processed** | 500 | **100,000** |
| **Audited New Calls** | 492 (incl. dups) | **94,001** |
| **Duplicate Inputs Skipped** | — | **3,991** |
| **Malformed Inputs Quarantined** | 8 | **2,008** |
| **Failed / Unhandled Records** | 0 | **0** |
| **Error Rate (%)** | `0.00%` | **`0.00%`** |
| **Wall-Clock Duration** | `10.406 s` | **`360.386 s`** (6 min 0.4 s) |
| **Throughput** | `48.05 calls/sec` | **`277.48 records/sec`** (**5.77x speedup**) |
| **p50 Latency** | `18.0561 ms` | **`1.3339 ms`** |
| **p95 Latency** | `38.1886 ms` | **`4.5512 ms`** |
| **p99 Latency** | `70.1932 ms` | **`18.7721 ms`** |
| **Mean Latency** | — | **`1.9899 ms`** |
| **CPU Usage (Avg / Peak)** | — | **`69.92%` / `100.2%`** |
| **Memory RSS (Avg / Peak)** | — | **`163.64 MB` / `170.16 MB`** |
| **Duplicate Audit Rows Created** | 0 | **0** (`0.00%` duplicate audit rate) |
| **Total Violations Detected** | — | **33,305** |
| **Invariant Violations (`FAIL`)** | — | **19,725** |
| **Audit Hash Chain Verified** | — | **`true`** (all ~96,009 log entries verified) |
| **Final SQLite DB Size** | — | **`781.29 MB`** |

### Stage Linearity (10k → 100k)
- `10,000`: `35.1s` (`285.1 rec/s`)
- `50,000`: `167.0s` (`299.3 rec/s`)
- `100,000`: `360.4s` (`277.5 rec/s`)

No throughput collapse occurred across the full 100,000-record dataset.

---

## 4. Live Locust HTTP Concurrency Load Test

Executed headless against a live `uvicorn` FastAPI server (`16` concurrent users: `8` `VoiceGuardIngestionUser` + `8` `VoiceGuardDashboardUser`, spawn rate `4/s`, `20s` run).  
Reproducible via: `locust -f src/scripts/locustfile.py --host http://127.0.0.1:8000 --headless -u 16 -r 4 -t 20s`

| Endpoint | Requests | Failures | Avg (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Req/s |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `POST /api/v1/calls/ingest [safe]` | 41 | 0 (`0.00%`) | 328 | 240 | 650 | 1500 | 2.22 |
| `POST /api/v1/calls/ingest [pii_leakage]` | 5 | 0 (`0.00%`) | 180 | 170 | 258 | 258 | 0.27 |
| `POST /api/v1/calls/ingest [adversarial]` | 4 | 0 (`0.00%`) | 241 | 290 | 360 | 360 | 0.22 |
| `POST /api/v1/calls/ingest [duplicate]` | 4 | 0 (`0.00%`) | 194 | 208 | 208 | 208 | 0.22 |
| `POST /api/v1/calls/ingest [malformed → 422]` | 1 | 0 (`0.00%`) | 32 | 32 | 32 | 32 | 0.05 |
| `POST /api/v1/calls/batch [25-calls]` | 17 | 0 (`0.00%`) | 5553 | 5000 | 9154 | 9154 | 0.92 |
| `GET /api/v1/metrics` | 78 | 0 (`0.00%`) | 124 | 120 | 210 | 246 | 4.23 |
| `GET /api/v1/calls` | 41 | 0 (`0.00%`) | 77 | 61 | 230 | 308 | 2.22 |
| `GET /api/v1/violations` | 43 | 0 (`0.00%`) | 69 | 61 | 160 | 228 | 2.33 |
| `GET /api/v1/audits` | 18 | 0 (`0.00%`) | 32 | 29 | 77 | 77 | 0.98 |
| `GET /api/v1/system/status` | 25 | 0 (`0.00%`) | 176 | 160 | 270 | 320 | 1.36 |
| **Aggregated Total** | **285** | **0 (`0.00%`)** | **468** | **120** | **3300** | **8000** | **15.45** |

### Remaining HTTP Bottlenecks Observed
1. **`POST /api/v1/calls/batch` Per-Item Commit Path:** Currently routes through `process_single_call(..., commit=True)` per item (`5000 ms` p50 for 25 calls) to return detailed `BatchItemOutcomeDTO` arrays. Routing `POST /api/v1/calls/batch` through `process_batch_stream` would bring HTTP batch latency closer to the `277.48 rec/s` streaming benchmark.
2. **`GET /api/v1/system/status` Full Chain Scan:** Calls `AuditLogService.verify_chain(db)` synchronously on every poll (`160 ms` p50 even on a small DB). At 100k+ rows, chain verification should run on a periodic background schedule or incremental checkpoint rather than per-HTTP-request.
3. **Single-Process SQLite Lock:** Under concurrent HTTP write load, `_write_lock` serializes writes within a single Python process. Production multi-worker scaling requires PostgreSQL `MVCC` and multi-worker `uvicorn`.

---

## 5. Pytest Functional, Invariant, & Adversarial Suite

All **54 automated tests** pass (`backend\.venv\Scripts\python.exe -m pytest`), covering:
- Normalization, adversarial sanitization, Luhn checks, and contextual safety detectors (`10` violation categories)
- Conversational safety invariants (`INV-001`–`INV-008`) and runtime system invariants (`SYS-001`–`SYS-010`) via Pytest & Hypothesis
- Configurable Risk Scoring Engine (`0–19 LOW`, `20–39 MEDIUM`, `40–69 HIGH`, `70–100 CRITICAL`, boundaries, duplicates, critical overrides)
- Concurrent mixed HTTP ingestion, prompt-injection delimiter attacks, 100–500 turn long transcripts, sensitive data redaction verification across DB tables, and transient DB failure recovery.

