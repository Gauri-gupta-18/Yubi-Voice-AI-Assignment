# AI VoiceGuard

**AI Voice Agent Safety & Invariant Verification Framework** — a deterministic auditing, invariant verification, risk scoring, and security observability platform built to audit autonomous voice agents against policy violations and safety breaches.

---

## 1. Project Overview

Manual QA sampling (1–2%) leaves nearly all autonomous voice-agent calls unaudited. **AI VoiceGuard** evaluates 100% of ingested voice-agent call transcripts and structured lifecycle events through a deterministic, versioned safety pipeline—producing explainable risk scores, enforcing hard safety invariants, redacting sensitive PII/PCI from protected logs, and recording a tamper-evident hash-chained audit trail.

---

## 2. Key Features

- **10 Policy Violation Categories (`SafetyDetectionEngine`):** Detects missing mandatory consent, sensitive PII/PCI exposure (with Luhn verification), unauthorized secret collection, false/misleading promises, unauthorized medical/financial advice, abusive/discriminatory language, missing AI/recording disclosures, missed high-risk escalations, prompt injection attempts, and unsafe multi-turn responses.
- **Contextual & Confidence-Aware Detection:** Supports exclusion patterns (negations, safe disclaimers, masked card references), multi-turn request-response pairing, and `CONFIRMED` vs. `UNCERTAIN` confidence classification (e.g., low ASR confidence or truncated calls).
- **Conversational & Runtime System Invariants (`INV-001`–`INV-008`, `SYS-001`–`SYS-010`):** Enforces unique call IDs, idempotent duplicate/reprocessing handling, immutable hash-chained audit history, critical-violation floor overrides, AI-override protection, and automatic PII redaction.
- **Configurable Risk Scoring (`0–100`):** Weighted formula across severity, violation count, repeat rules, sensitive exposure, missed escalation, and semantic confidence (`0–19 LOW`, `20–39 MEDIUM`, `40–69 HIGH`, `70–100 CRITICAL`) with itemized explanations and remediation actions.
- **Versioned Policy Registry (`PolicyRegistry`):** Declarative YAML policies (`v1.0.0`, `v1.1.0`) with SHA-256 checksums and zero-code-change extensibility.
- **Enterprise Security Dashboard:** 6-page dark-theme React + TypeScript + Tailwind + Recharts UI (Overview, Call Monitoring, Violation Center, Audit Details, Analytics, System Health) backed live by FastAPI endpoints.

---

## 3. Architecture

Full architectural diagrams, portable SQLite/PostgreSQL database schema, and safety invariant proofs are documented in [ARCHITECTURE.md](ARCHITECTURE.md).

```text
Raw Call / Batch ─▶ Validation & Quarantine DLQ ─▶ Normalization & Sanitizer
                                                          │
                         ┌────────────────────────────────┴────────────────────────────────┐
                         ▼                                                                 ▼
             Safety Detection Engine                                         Invariant Verification Engine
             (Compiled Contextual Rules)                                     (INV-001..INV-008 State Checks)
                         └────────────────────────────────┬────────────────────────────────┘
                                                          ▼
                                       Configurable Risk Scoring & Redactor
                                                          │
                                                          ▼
                          SystemInvariantVerifier (SYS-001..SYS-010) ─▶ ACID Persistence + Hash-Chained AuditLog
                                                          │
                                                          ▼
                                      FastAPI REST API ─▶ React Observability Dashboard
```

### Repository Layout

```text
Yubi-Voice-AI-Assignment/
├── README.md
├── SUBMISSION.md
├── ARCHITECTURE.md
├── BENCHMARK_REPORT.md
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── pytest.ini
├── src/
│   ├── app/              # FastAPI backend, domain models, detectors, invariants, scoring, persistence
│   ├── policies/         # Versioned YAML safety policy bundles (v1.0.0, v1.1.0)
│   ├── scripts/          # DB bootstrap/seeder, synthetic generator, Locust load test, 100k benchmark
│   └── frontend/         # React + TypeScript + Tailwind CSS + Recharts dashboard + Nginx Dockerfile
└── tests/                # Unit, integration, edge-case, Hypothesis, and adversarial Pytest suites
```

---

## 4. Technology Stack

- **Backend:** Python 3.12, FastAPI `0.165.2`, Pydantic `2.14.4`, SQLAlchemy `2.1.10`, Uvicorn `0.55.0`, PyYAML `6.0.4`
- **Database:** SQLite (WAL mode, `cache_size=-64000`, `mmap_size=268435456`) with PostgreSQL-compatible portable schema
- **Frontend:** React `18.3.1`, TypeScript `5.7.2`, Tailwind CSS `3.4.17`, Recharts `2.15.0`, Lucide Icons, Nginx
- **Testing & Load Simulation:** Pytest `8.4.2`, Hypothesis `6.170.29`, HTTPX `0.29.0`, Locust `2.48.0`, psutil `6.1.1`
- **Containers:** Docker & Docker Compose

---

## 5. Setup & One-Command Execution

### One-Command Docker Demo (Recommended)

```bash
docker compose up --build
```

On startup, the backend container automatically initializes the SQLite database, loads versioned policies, seeds **250 sample evaluation calls** (completing in a few seconds, well within three minutes), passes the `/api/v1/health` check, and launches:
- **Dashboard UI:** `http://localhost:3000`
- **Backend REST API:** `http://localhost:8000`
- **Interactive OpenAPI Docs (Swagger / ReDoc):** `http://localhost:8000/docs` and `http://localhost:8000/redoc`

### Local Development Setup (Without Docker)

1. **Backend:**
   ```bash
   python -m venv .venv
   # Windows: .venv\Scripts\activate | Linux/macOS: source .venv/bin/activate
   pip install -r requirements.txt
   set PYTHONPATH=src   # Linux/macOS: export PYTHONPATH=src
   python src/scripts/bootstrap_and_seed.py --count 250
   uvicorn app.main:app --app-dir src --host 127.0.0.1 --port 8000
   ```
2. **Frontend (separate terminal):**
   ```bash
   cd src/frontend
   npm ci
   npm run dev
   ```
   Open `http://localhost:5173`.

---

## 6. API Documentation

Interactive OpenAPI schemas are served live at `/docs` and `/openapi.json`.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/v1/calls/ingest` | Ingest, normalize, audit, and persist a single call (`201` new, `200` duplicate replay, `409` conflicting payload, `422` malformed) |
| `POST` | `/api/v1/calls/batch` | Ingest a batch of raw calls with per-item quarantine and conflict isolation |
| `POST` | `/api/v1/calls/{call_id}/reprocess` | Idempotently reprocess a call under active or specified `policy_version` |
| `GET` | `/api/v1/calls` | Paginated call listing with `search`, `risk_category`, `overall_status`, `agent_id` filters |
| `GET` | `/api/v1/calls/{call_id}` | Full forensic call view (turns, events, evaluations, violations, invariants) |
| `GET` | `/api/v1/audits` | Paginated immutable hash-chained audit logs (`prev_hash` → `entry_hash`) |
| `GET` | `/api/v1/violations` | Paginated violations filterable by `severity`, `policy_version`, `category`, `rule_id` |
| `GET` | `/api/v1/metrics` | Aggregated KPIs, compliance rate, latency, throughput, top violated rules, time-series |
| `GET` | `/api/v1/system/status` | API/DB status, audit chain verification, batch queue jobs, worker info, policies |
| `GET` | `/api/v1/health` | Service readiness & DB connectivity probe |

---

## 7. Testing Instructions

Run the complete unit, integration, edge-case, Hypothesis property-based, invariant, and adversarial test suite:

```bash
python -m pytest
```

Test coverage includes:
- `tests/unit/test_normalization_and_detectors.py` — Unicode obfuscation stripping, Luhn PAN validation, timeline ordering
- `tests/unit/test_safety_detection_engine.py` — Positive & negative tests for all 10 violation categories, contextual exclusions, uncertainty, and policy extensibility
- `tests/unit/test_invariants_and_scoring.py` & `tests/unit/test_risk_scoring_engine.py` — `INV-001`–`INV-008`, all risk bands (`0–19`, `20–39`, `40–69`, `70–100`), boundary values, duplicate deduplication, critical overrides
- `tests/integration/test_api_and_idempotency.py` & `tests/integration/test_system_invariants.py` — Endpoint contracts, concurrency, Hypothesis fuzzing, immutable audit history, DB rollback recovery, reprocessing
- `tests/adversarial/test_adversarial_and_concurrency.py` — Concurrent mixed workloads, delimiter prompt injections, long transcripts, sensitive data scrubbing

---

## 8. Benchmark Instructions

Run the reproducible synthetic 100,000-record benchmark:

```bash
python src/scripts/run_benchmark.py --count 100000 --baseline-count 500 --chunk-size 1000 --seed 42
```

Run a quick 5,000-record sample benchmark:

```bash
python src/scripts/run_benchmark.py --count 5000 --baseline-count 200 --chunk-size 1000 --seed 42
```

Run the Locust HTTP load test against a running backend on port `8000`:

```bash
locust -f src/scripts/locustfile.py --host http://127.0.0.1:8000 --headless -u 16 -r 4 -t 20s
```

See [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) for full empirically measured environment specs, throughput, latency percentiles, and bottleneck analysis.

