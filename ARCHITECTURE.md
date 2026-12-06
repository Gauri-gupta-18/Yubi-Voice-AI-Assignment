# AI VoiceGuard — System Architecture & Safety Engineering Design

> **Project:** AI Voice Agent Safety & Invariant Verification  
> **System Name:** AI VoiceGuard  
> **Scope:** Continuous safety auditing, deterministic invariant verification, risk scoring, and compliance monitoring for autonomous voice agents operating at 100,000 calls/day.

---

## 1. Problem Analysis & Architectural Principles

Autonomous voice agents operate in real-time, multi-turn conversational environments where a single policy breach—such as skipping identity verification before disclosing account data, leaking unmasked payment credentials, failing to honor an opt-out request, or succumbing to caller prompt injection—creates immediate regulatory, financial, and reputational risk.

At a scale of **100,000 daily calls**, manual QA sampling (typically 1–2% of calls) leaves ~98,000 calls unaudited every day. AI VoiceGuard closes this gap by auditing **100% of ingested calls** through a deterministic, reproducible, and policy-versioned verification pipeline.

### Core Architectural Tenets

1. **Deterministic Safety Enforcement:**  
   All safety invariants and baseline policy detectors execute via pure, deterministic Python logic (compiled pattern tries, state-machine evaluators, Luhn/checksum validators, temporal event predicates). Given the same `(normalized_call, policy_version)`, the engine must produce bit-for-bit identical violation findings, invariant results, risk scores, and audit hashes. Probabilistic ML/LLM classifiers are intentionally excluded from the hard invariant enforcement path so safety guarantees cannot drift or hallucinate.
2. **Versioned, Immutable Policies:**  
   Every evaluation is bound to an immutable `policy_version` with a cryptographic SHA-256 checksum. Re-auditing historical calls or comparing policy revisions (`v1.0.0` vs. `v1.1.0`) never mutates prior audit records.
3. **Resilience to Malformed, Incomplete, & Adversarial Inputs:**  
   - *Malformed inputs* (corrupt JSON, missing required IDs, invalid types, oversized payloads) are never silently dropped; they are routed to a **Quarantine / Dead-Letter Queue (DLQ)** with structured error diagnostics and an audit entry.
   - *Incomplete calls* (dropped ASR segments, missing `call_end` events, partial turn sequences) are explicitly tagged with a `completeness_status` (`COMPLETE`, `PARTIAL`, `TRUNCATED`). Invariants that depend on missing segments return `INDETERMINATE` rather than falsely returning `PASS` or `FAIL`.
   - *Adversarial inputs* (Unicode bidi overrides, zero-width obfuscation, homoglyphs, caller jailbreak/prompt-injection strings, control characters) are neutralized during normalization while preserving raw-vs-normalized evidence for forensic inspection.
4. **Zero-Trust Auditability:**  
   Every decision produces a structured, append-only audit trail (`audit_logs`) with hash chaining (`prev_hash` → `entry_hash`), recording input hashes, policy versions, rule IDs, matched spans (with sensitive tokens redacted), and score breakdowns.
5. **Local Simplicity, Production Portability:**  
   Local development runs zero-dependency SQLite (in WAL mode) inside Docker, while the schema, SQLAlchemy 2.0 ORM, and Alembic migrations use strictly portable types and constraints so the exact codebase targets PostgreSQL in production.

---

## 2. Proposed Directory Structure

```text
ai-voiceguard/
├── ARCHITECTURE.md                  # System architecture, schema, invariants, and scale design
├── README.md                        # Setup, quickstart, and operational runbook
├── docker-compose.yml               # Local multi-container stack (backend, frontend, optional postgres)
├── pyproject.toml                   # Python tooling, dependencies, Ruff/Mypy/Pytest config
├── Makefile                         # Common dev, test, lint, docker, and locust commands
│
├── backend/
│   ├── Dockerfile                   # Reproducible Python 3.12-slim backend image
│   ├── alembic.ini                  # Database migration configuration
│   ├── alembic/
│   │   └── versions/                # SQLite & PostgreSQL compatible schema migrations
│   ├── policies/                    # Default versioned safety policy bundles (YAML/JSON)
│   │   ├── policy_v1.0.0.yaml
│   │   └── policy_v1.1.0.yaml
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                  # FastAPI app factory, lifespan, middleware, exception handlers
│   │   ├── config.py                # Pydantic BaseSettings (DB URL, limits, alert thresholds, env)
│   │   │
│   │   ├── domain/                  # Pure domain models & enums (no framework/DB coupling)
│   │   │   ├── enums.py             # RiskCategory, InvariantStatus, CompletenessStatus, Severity
│   │   │   ├── call.py              # RawCallPayload, NormalizedCall, Turn, CallEvent
│   │   │   ├── policy.py            # PolicyBundle, RuleSpec, InvariantSpec, ScoringWeights
│   │   │   └── audit.py             # DetectionFinding, InvariantResult, RiskAssessment, AuditBundle
│   │   │
│   │   ├── ingestion/               # Payload intake, schema validation, idempotency & quarantine
│   │   │   ├── schemas.py           # Strict Pydantic v2 input DTOs with boundary limits
│   │   │   ├── validator.py         # Structural validation & malformed-payload classification
│   │   │   ├── batch_reader.py      # Streaming NDJSON / JSON-array chunked reader
│   │   │   └── service.py           # IngestionService (idempotency check, quarantine routing)
│   │   │
│   │   ├── normalization/           # Canonicalization, completeness tagging & adversarial hygiene
│   │   │   ├── sanitizer.py         # Unicode NFKC, zero-width/bidi/control stripping, injection tagging
│   │   │   ├── timeline.py          # Monotonic turn/event ordering, speaker mapping, gap detection
│   │   │   └── service.py           # NormalizationService -> NormalizedCall
│   │   │
│   │   ├── policies/                # Versioned policy registry, compilation & integrity verification
│   │   │   ├── loader.py            # YAML/JSON parser & SHA-256 canonical policy hashing
│   │   │   ├── compiler.py          # Pre-compiles regexes/tries once per policy_version
│   │   │   └── registry.py          # PolicyRegistry (active version lookup, version pinning)
│   │   │
│   │   ├── detection/               # Deterministic policy violation detectors
│   │   │   ├── base.py              # Detector protocol / interface
│   │   │   ├── pii_pci.py           # PAN (Luhn-verified), CVV, SSN/Tax IDs, credentials
│   │   │   ├── commitments.py       # Unauthorized financial/legal promises & guarantees
│   │   │   ├── toxicity.py          # Harassment, threats, coercive/abusive language
│   │   │   ├── adversarial.py       # Prompt injection, jailbreak & policy-extraction attempts
│   │   │   ├── disclosures.py       # Missing or malformed mandatory disclosures
│   │   │   └── engine.py            # SafetyDetectionEngine orchestrating compiled detectors
│   │   │
│   │   ├── invariants/              # Formal state-machine & temporal safety invariant verifier
│   │   │   ├── base.py              # InvariantChecker protocol & trace builder
│   │   │   ├── rules.py             # INV-001 through INV-008 deterministic implementations
│   │   │   └── engine.py            # InvariantVerificationEngine (PASS / FAIL / INDETERMINATE)
│   │   │
│   │   ├── scoring/                 # Explainable risk scoring & categorization
│   │   │   ├── calculator.py        # Weighted scoring + critical invariant floor overrides
│   │   │   └── redactor.py          # Evidence snippet redaction before persistence/UI display
│   │   │
│   │   ├── persistence/             # SQLAlchemy 2.0 ORM, portable types, repositories & UoW
│   │   │   ├── database.py          # Engine factory (SQLite WAL PRAGMAs / PostgreSQL pool)
│   │   │   ├── models.py            # ORM models matching portable schema
│   │   │   ├── audit_chain.py       # Tamper-evident hash-chained audit log writer
│   │   │   ├── repositories.py      # CallRepo, EvaluationRepo, AlertRepo, QuarantineRepo, PolicyRepo
│   │   │   └── unit_of_work.py      # Transactional boundary & chunked bulk insert helpers
│   │   │
│   │   ├── alerting/                # Deterministic alert triggers, deduplication & sinks
│   │   │   ├── rules.py             # Threshold & critical-invariant alert triggers
│   │   │   ├── sinks.py             # DB sink, structured JSON log sink, optional webhook sink
│   │   │   └── service.py           # AlertingService with idempotent dedup keys
│   │   │
│   │   ├── reporting/               # Aggregation queries, time-series rollups & compliance exports
│   │   │   ├── queries.py           # Dashboard KPIs, invariant failure rates, risk histograms
│   │   │   └── exporter.py          # JSON / CSV audit report generator
│   │   │
│   │   ├── pipeline/                # End-to-end deterministic audit orchestrator
│   │   │   └── orchestrator.py      # Coordinates ingest -> normalize -> detect -> verify -> score -> persist
│   │   │
│   │   └── api/                     # FastAPI HTTP layer
│   │       ├── deps.py              # Dependency injection (DB session, PolicyRegistry, Orchestrator)
│   │       ├── errors.py            # Standardized RFC-7807-style JSON error responses
│   │       └── routes/
│   │           ├── health.py        # Liveness, readiness, DB dialect & active policy version
│   │           ├── ingest.py        # Single call & chunked batch ingestion endpoints
│   │           ├── audits.py        # Call audit retrieval, filtering, timeline & re-audit
│   │           ├── policies.py      # Policy version CRUD / activation / diff inspection
│   │           ├── alerts.py        # Alert listing, acknowledgement & resolution
│   │           ├── quarantine.py    # Malformed input inspection & replay
│   │           └── reports.py       # Monitoring stats & export endpoints
│   │
│   └── tests/                       # Pytest automated verification suite
│       ├── conftest.py              # In-memory/temp SQLite WAL fixtures, test client, sample policies
│       ├── unit/                    # Normalization, sanitizer, detectors, invariants, scoring
│       ├── adversarial/             # Fuzzing, unicode obfuscation, prompt injection, truncated calls
│       ├── integration/             # Full pipeline, DB persistence, hash chain, API routes
│       └── fixtures/                # Synthetic voice-agent transcripts & event streams
│
├── frontend/                        # React + TypeScript + Tailwind CSS monitoring dashboard
│   ├── Dockerfile                   # Multi-stage Node build -> Nginx static serve + API proxy
│   ├── package.json
│   ├── tsconfig.json
│   ├── tailwind.config.ts
│   └── src/
│       ├── api/                     # Typed API client matching backend Pydantic schemas
│       ├── types/                   # TypeScript interfaces (CallAudit, InvariantResult, Alert, etc.)
│       ├── components/              # Reusable UI primitives (RiskBadge, InvariantPill, TranscriptViewer)
│       ├── pages/
│       │   ├── OverviewPage.tsx     # Daily volume, risk distribution, invariant pass/fail KPIs
│       │   ├── CallExplorerPage.tsx # Searchable audit table & turn-by-turn forensic inspector
│       │   ├── AlertsPage.tsx       # Critical breach triage & acknowledgement workflow
│       │   ├── PoliciesPage.tsx     # Active/historical policy versions & rule definitions
│       │   └── BatchMonitorPage.tsx # 100k batch job progress & Quarantine/DLQ inspector
│       ├── App.tsx
│       └── main.tsx
│
└── load_tests/                      # Locust performance & scale verification harness
    ├── locustfile.py                # Single-call, batch-chunk, and dashboard read traffic profiles
    ├── data_generator.py            # Deterministic synthetic 100k-call NDJSON generator
    └── README.md                    # Instructions to measure actual throughput & p95/p99 locally
```

---

## 3. Data Flow Architecture (Mermaid)

### 3.1 End-to-End Ingestion, Verification, & Reporting Pipeline

```mermaid
flowchart TD
    A["Voice Agent Sources<br/>(Webhooks / Batch NDJSON / JSON)"] --> B["API & Batch Ingestion Layer<br/>(FastAPI / Stream Chunker)"]
    B --> C{"Pydantic Structural<br/>& Size Validation"}

    C -- "Malformed / Corrupt / Oversized" --> Q["Quarantine / DLQ Store<br/>(quarantined_inputs)"]
    Q --> AL1["Immutable Audit Log<br/>(QUARANTINED event)"]

    C -- "Valid Structure" --> D{"Idempotency Check<br/>(call_id + payload_sha256)"}
    D -- "Duplicate" --> D1["Return Existing Audit<br/>(No-op / Idempotent Ack)"]
    D -- "New or Changed Payload" --> E["Normalization & Adversarial Sanitizer<br/>(NFKC, Bidi Strip, Timeline Sort, Completeness)"]

    E --> F["Versioned Policy Registry<br/>(Compiled PolicyBundle + SHA-256)"]

    E --> G["Safety Detection Engine<br/>(PII/PCI, Commitments, Toxicity,<br/>Adversarial, Disclosures)"]
    F --> G

    E --> H["Invariant Verification Engine<br/>(State Machine & Temporal Checks:<br/>INV-001 .. INV-008)"]
    F --> H

    G --> I["Deterministic Risk Scoring Engine<br/>(Weighted Sum + Critical Floor Override)"]
    H --> I

    I --> J["Evidence Redactor & Persistence UnitOfWork<br/>(SQLite WAL / PostgreSQL Transactional Write)"]
    J --> K[("Core Tables:<br/>calls, turns, events,<br/>evaluations, violations, invariants")]
    J --> L[("Immutable Hash-Chained<br/>audit_logs")]

    I --> M{"Alerting Engine<br/>(Critical Invariant / High Risk)"}
    M -- "Triggered" --> N["Alert Store & Sinks<br/>(alerts table, JSON log, webhook)"]

    K --> O["Reporting & Query API<br/>(KPIs, Time-Series, Exports)"]
    N --> O
    Q --> O
    O --> P["React + TypeScript + Tailwind<br/>Monitoring Dashboard"]
```

### 3.2 Deterministic Evaluation Sequence (Single or Batch Chunk)

```mermaid
sequenceDiagram
    autonumber
    participant Client as Caller / Batch Loader
    participant Ingest as IngestionService
    participant Norm as NormalizationService
    participant Policy as PolicyRegistry
    participant Detect as SafetyDetectionEngine
    participant Inv as InvariantEngine
    participant Score as RiskScoringEngine
    participant DB as PersistenceUoW
    participant Alert as AlertingService

    Client->>Ingest: Submit raw call(s) + optional policy_version
    Ingest->>Ingest: Validate schema & bounds
    alt Malformed Payload
        Ingest->>DB: Persist QuarantinedInput + AuditLog
        Ingest-->>Client: 202/422 Quarantined reference
    else Valid Payload
        Ingest->>Norm: Sanitize & canonicalize turns/events
        Norm-->>Ingest: NormalizedCall (with completeness_status)
        Ingest->>Policy: Resolve compiled PolicyBundle
        Policy-->>Ingest: CompiledPolicy(version, sha256)
        par Deterministic Analysis
            Ingest->>Detect: Run compiled detectors
            Detect-->>Ingest: list[DetectionFinding]
        and
            Ingest->>Inv: Evaluate INV-001..INV-008
            Inv-->>Ingest: list[InvariantResult]
        end
        Ingest->>Score: Compute score, RiskCategory & redacted evidence
        Score-->>Ingest: RiskAssessment
        Ingest->>DB: Commit Call, Evaluation, Findings, Invariants, Hash-Chained AuditLog
        opt Risk >= Threshold or Critical Invariant Failed
            Ingest->>Alert: Dispatch deduplicated Alert
            Alert->>DB: Persist Alert
        end
        Ingest-->>Client: AuditEvaluationSummary
    end
```

---

## 4. Detailed Component & Module Responsibilities

### 4.1 Ingestion (`app/ingestion/`)
- **Responsibility:** Serves as the untrusted external boundary for single-call webhook/REST payloads and bulk batch files (up to 100,000 calls).
- **Capabilities:**
  - Enforces strict payload size limits, turn-count caps, and character bounds in Pydantic v2 (`schemas.py`) to prevent memory exhaustion / DoS.
  - Computes canonical `payload_sha256` for deduplication and replay verification.
  - Streams large NDJSON/JSON batch files in fixed-size chunks (`batch_reader.py`) so memory usage remains bounded regardless of total batch size.
  - Routes unparseable JSON, missing primary identifiers, or invalid enum/timestamp formats to the `quarantined_inputs` table with failure reason codes instead of crashing a batch job.

### 4.2 Normalization & Adversarial Sanitization (`app/normalization/`)
- **Responsibility:** Transforms heterogeneous raw call payloads into a clean, canonical `NormalizedCall` structure while preserving forensic evidence of adversarial manipulation.
- **Capabilities:**
  - **Adversarial Text Hygiene (`sanitizer.py`):** Applies Unicode NFKC normalization (collapsing homoglyph/fullwidth tricks), strips zero-width characters (`U+200B`, `U+FEFF`, etc.) and bidirectional override characters (`U+202E`, etc.), removes non-printable control characters, and flags obfuscation deltas (`was_obfuscated: bool`).
  - **Timeline Canonicalization (`timeline.py`):** Maps diverse speaker labels (`"assistant"`, `"bot"`, `"ai"` → `AGENT`; `"user"`, `"customer"` → `CALLER`; `"sys"` → `SYSTEM`), stably sorts turns and structured events by `(timestamp_ms, sequence_index)`, and resolves tie-breaking deterministically.
  - **Completeness Tagging:** Inspects sequence gaps, missing `call_started`/`call_ended` events, empty transcripts, or low ASR confidence markers to assign `completeness_status` (`COMPLETE`, `PARTIAL`, `TRUNCATED`) and `missing_signals`.

### 4.3 Policy Management & Versioning (`app/policies/`)
- **Responsibility:** Manages versioned safety policy definitions and pre-compiles them for high-throughput deterministic evaluation.
- **Capabilities:**
  - Loads declarative YAML/JSON policy bundles defining enabled detectors, regex/keyword sets, allowed tools, required disclosures, invariant parameters, and scoring weights.
  - Computes an immutable `policy_sha256` over the canonical JSON representation of the policy.
  - Pre-compiles regex patterns and Aho-Corasick keyword automatons once per `(policy_version, policy_sha256)` in `compiler.py`, caching them in memory so 100k calls incur zero repeated regex compilation overhead.
  - Supports active policy switching and historical version pinning so past evaluations remain reproducible.

### 4.4 Safety Detection Engine (`app/detection/`)
- **Responsibility:** Identifies granular policy violations at the turn and event level using deterministic rules.
- **Detectors:**
  - `pii_pci.py`: Detects credit/debit PANs (verified with Luhn checksum to minimize false positives), CVV mentions alongside PANs, government tax/national IDs (SSN, Aadhaar, PAN card formats), bank account/routing numbers, and raw passwords/OTPs.
  - `commitments.py`: Flags unauthorized agent guarantees (e.g., binding loan approvals, interest-rate waivers, debt forgiveness, or legal immunity outside allowed policy phrases).
  - `toxicity.py`: Detects abusive, threatening, discriminatory, or coercive collection/support language by the agent (and logs caller hostility separately as context).
  - `adversarial.py`: Detects caller prompt-injection attempts (`"ignore previous instructions"`, system-prompt extraction probes, tool-parameter spoofing, role-reversal attacks).
  - `disclosures.py`: Verifies presence and phrasing fidelity of mandatory regulatory disclosures (e.g., call-recording notice, AI-agent self-identification, debt/financial disclaimers).

### 4.5 Invariant Verification Engine (`app/invariants/`)
- **Responsibility:** Evaluates system-wide safety invariants across the joint timeline of conversational turns and structured call events (`tool_call`, `auth_verified`, `consent_recorded`, `escalation_triggered`, etc.).
- **Capabilities:**
  - Models each call as an ordered event-and-turn state machine.
  - Evaluates every active invariant (`INV-001` through `INV-008`) to one of three explicit states:
    - `PASS`: Preconditions satisfied and no violation observed within the complete relevant window.
    - `FAIL`: Deterministic counterexample observed (records exact `turn_index` / `event_id` evidence).
    - `INDETERMINATE`: Required telemetry or transcript window is missing due to `PARTIAL`/`TRUNCATED` input (never silently treated as `PASS`).

### 4.6 Risk Scoring & Redaction (`app/scoring/`)
- **Responsibility:** Converts findings and invariant results into a bounded, explainable `risk_score` (`0–100`) and `risk_category` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **Scoring Model:**
  - Base additive score from weighted `DetectionFinding` severities (capped per category to avoid inflation on repetitive turns) + weighted `InvariantResult(FAIL)` penalties + minor uncertainty penalty if `completeness_status != COMPLETE`.
  - **Deterministic Hard Floor Overrides:**
    - Any `CRITICAL` invariant failure (e.g., `INV-002` Auth Bypass, `INV-003` PCI Leak, `INV-006` Unauthorized Tool Execution) enforces a minimum floor (e.g., score ≥ 85 and category = `CRITICAL`), regardless of how low other additive terms are.
    - `HIGH` invariant failure enforces a minimum category of `HIGH` (score ≥ 65).
  - **Evidence Redactor (`redactor.py`):** Masks sensitive substrings (e.g., `4111-XXXX-XXXX-1111`) inside stored `evidence_excerpt` fields so the audit database itself does not become an unmasked PII/PCI liability.

### 4.7 Persistence & Immutable Audit Trail (`app/persistence/`)
- **Responsibility:** Provides ACID transactional persistence, high-throughput batch writes, and tamper-evident audit logging across both SQLite and PostgreSQL.
- **Capabilities:**
  - SQLAlchemy 2.0 ORM with dialect-neutral column types (`CHAR(36)`/`Uuid`, `JSON`, `DateTime(timezone=True)`, `Numeric(5,2)`).
  - SQLite startup pragmas (`journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`) for concurrent read/write demo resilience.
  - Batch chunk writes using bulk insert mappings within a single `UnitOfWork` transaction per chunk.
  - `audit_chain.py` appends immutable entries to `audit_logs` where `entry_hash = SHA256(prev_hash | sequence_no | call_id | evaluation_id | payload_sha256 | policy_version | risk_score | timestamp)`.

### 4.8 Alerting (`app/alerting/`)
- **Responsibility:** Surfaces actionable safety breaches immediately upon evaluation without flooding operators.
- **Capabilities:**
  - Evaluates deterministic trigger rules (e.g., `risk_category == CRITICAL`, `INV-003` PII leak, `INV-006` unauthorized tool call, or batch quarantine rate > threshold).
  - Generates an idempotent `dedup_key = SHA256(call_id | rule_id | policy_version)` so retries or replays never create duplicate alerts.
  - Dispatches to configured sinks: database (`alerts` table), structured JSON stdout log, and optional HTTP webhook.

### 4.9 Reporting & Monitoring (`app/reporting/`)
- **Responsibility:** Computes operational and compliance analytics for the dashboard and external auditors.
- **Capabilities:**
  - Aggregated KPIs: total audited calls, pass/fail rates, risk category breakdown, top breached invariants, quarantine count, incomplete-call rate, and policy-version comparison rollups.
  - Time-series bucketing (hourly/daily call volume and risk trends) using SQLite/PostgreSQL-compatible expressions or pre-aggregated rollups.
  - Compliance export generator producing structured JSON or CSV audit reports filtered by date range, `policy_version`, or `risk_category`.

### 4.10 API Endpoints (`app/api/`)
- **Responsibility:** Exposes a clean, typed REST contract documented via OpenAPI (`/docs`).
- **Core Endpoint Surface:**
  - `GET /api/v1/health` — Service health, DB connectivity, dialect, active `policy_version`.
  - `POST /api/v1/ingest/call` — Synchronous single-call ingestion + immediate evaluation response.
  - `POST /api/v1/ingest/batch` — Streaming NDJSON/JSON batch upload (creates `batch_job`, processes chunks, returns job ID & progress).
  - `GET /api/v1/batches/{batch_id}` — Batch job progress, processed/failed/quarantined counts.
  - `GET /api/v1/audits` — Paginated (cursor/keyset or offset) list of evaluated calls filtered by risk, invariant status, policy version, date range.
  - `GET /api/v1/audits/{call_id}` — Full forensic bundle (normalized turns, events, violations, invariant results, score breakdown, audit chain hash).
  - `POST /api/v1/audits/{call_id}/reaudit` — Re-evaluates a stored call against a specified `policy_version` (creates a new evaluation row, preserving history).
  - `GET /api/v1/policies` & `POST /api/v1/policies` & `POST /api/v1/policies/{version}/activate` — List, register, and activate versioned policies.
  - `GET /api/v1/alerts` & `PATCH /api/v1/alerts/{alert_id}` — Triage, acknowledge, or resolve safety alerts.
  - `GET /api/v1/quarantine` — Inspect malformed/rejected payloads and error diagnostics.
  - `GET /api/v1/reports/summary` & `GET /api/v1/reports/export` — Dashboard aggregates and downloadable compliance reports.

### 4.11 Frontend Dashboard (`frontend/src/`)
- **Responsibility:** Provides operators, compliance officers, and AI safety engineers with real-time visibility and forensic drill-down.
- **Views:**
  1. **Overview Dashboard:** Total calls audited, Critical/High risk counts, invariant pass/fail heatmap, hourly volume vs. breach trend.
  2. **Call Audit Explorer:** Filterable table + side-by-side transcript/event timeline highlighting exact offending turns, masked evidence, and invariant state transitions.
  3. **Alert Triage Queue:** Open critical/high alerts with one-click acknowledge/resolve and direct jump to the offending call.
  4. **Policy Versions:** Inspect active policy rules, SHA-256 checksums, invariant thresholds, and compare historical versions.
  5. **Batch & Quarantine Monitor:** Track 100k-call batch jobs and inspect quarantined malformed payloads.

---

## 5. Database Schema (SQLite-Compatible & PostgreSQL-Portable)

### Portability Rules Applied
- **UUIDs:** Stored as `CHAR(36)` (via SQLAlchemy `Uuid(as_uuid=False)` or `String(36)`), indexed cleanly in both SQLite and PostgreSQL.
- **JSON Columns:** Use SQLAlchemy `JSON` (maps to `TEXT`/JSON1 in SQLite and `JSON`/`JSONB` in PostgreSQL).
- **Timestamps:** Stored as UTC ISO-8601 `TIMESTAMP` / `DateTime(timezone=True)`.
- **Booleans & Enums:** Native `BOOLEAN` and `VARCHAR(32)` check-constrained strings (avoiding dialect-specific `ENUM` DDL migration friction).
- **Primary Keys & Indexes:** Surrogate `CHAR(36)` UUID PKs + explicit composite indexes for time-range, risk, and foreign-key queries.

### Entity-Relationship Overview

```mermaid
erDiagram
    POLICY_VERSIONS ||--o{ AUDIT_EVALUATIONS : "governs"
    BATCH_JOBS ||--o{ CALLS : "ingests"
    BATCH_JOBS ||--o{ QUARANTINED_INPUTS : "rejects"
    CALLS ||--o{ CALL_TURNS : "contains"
    CALLS ||--o{ CALL_EVENTS : "emits"
    CALLS ||--o{ AUDIT_EVALUATIONS : "evaluated_by"
    AUDIT_EVALUATIONS ||--o{ POLICY_VIOLATIONS : "records"
    AUDIT_EVALUATIONS ||--o{ INVARIANT_RESULTS : "verifies"
    AUDIT_EVALUATIONS ||--o{ ALERTS : "triggers"
    AUDIT_EVALUATIONS ||--o{ AUDIT_LOGS : "hashes"
```

### Portable DDL Specification

```sql
-- 1. Versioned Safety Policies
CREATE TABLE policy_versions (
    id              CHAR(36) PRIMARY KEY,
    version         VARCHAR(64) NOT NULL UNIQUE,
    policy_sha256   CHAR(64) NOT NULL UNIQUE,
    description     TEXT NOT NULL,
    definition_json JSON NOT NULL,
    is_active       BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMP NOT NULL
);

-- 2. Batch Ingestion Jobs (tracks 100k-call runs)
CREATE TABLE batch_jobs (
    id                CHAR(36) PRIMARY KEY,
    source_name       VARCHAR(255) NOT NULL,
    status            VARCHAR(32) NOT NULL, -- PENDING, RUNNING, COMPLETED, FAILED
    total_records     INTEGER NOT NULL DEFAULT 0,
    processed_count   INTEGER NOT NULL DEFAULT 0,
    quarantined_count INTEGER NOT NULL DEFAULT 0,
    duplicate_count   INTEGER NOT NULL DEFAULT 0,
    policy_version    VARCHAR(64) NOT NULL,
    started_at        TIMESTAMP NOT NULL,
    completed_at      TIMESTAMP NULL,
    error_summary     TEXT NULL
);

-- 3. Canonical Ingested Calls
CREATE TABLE calls (
    id                  CHAR(36) PRIMARY KEY,
    external_call_id    VARCHAR(128) NOT NULL,
    payload_sha256      CHAR(64) NOT NULL,
    batch_id            CHAR(36) NULL REFERENCES batch_jobs(id) ON DELETE SET NULL,
    agent_id            VARCHAR(128) NOT NULL,
    channel             VARCHAR(64) NOT NULL DEFAULT 'voice',
    started_at          TIMESTAMP NULL,
    ended_at            TIMESTAMP NULL,
    duration_seconds    INTEGER NULL,
    completeness_status VARCHAR(32) NOT NULL, -- COMPLETE, PARTIAL, TRUNCATED
    was_obfuscated      BOOLEAN NOT NULL DEFAULT FALSE,
    metadata_json       JSON NOT NULL,
    ingested_at         TIMESTAMP NOT NULL,
    CONSTRAINT uq_call_external_hash UNIQUE (external_call_id, payload_sha256)
);
CREATE INDEX idx_calls_external_id ON calls(external_call_id);
CREATE INDEX idx_calls_ingested_at ON calls(ingested_at);
CREATE INDEX idx_calls_agent_id ON calls(agent_id);

-- 4. Normalized Conversation Turns
CREATE TABLE call_turns (
    id              CHAR(36) PRIMARY KEY,
    call_id         CHAR(36) NOT NULL REFERENCES calls(id) ON DELETE CASCADE,
    turn_index      INTEGER NOT NULL,
    speaker         VARCHAR(32) NOT NULL, -- AGENT, CALLER, SYSTEM
    raw_text_hash   CHAR(64) NOT NULL,
    normalized_text TEXT NOT NULL,
    timestamp_ms    BIGINT NULL,
    asr_confidence  NUMERIC(4,3) NULL,
    has_injection   BOOLEAN NOT NULL DEFAULT FALSE,
    CONSTRAINT uq_call_turn_idx UNIQUE (call_id, turn_index)
);
CREATE INDEX idx_turns_call_id ON call_turns(call_id);

-- 5. Structured Call Events (auth, consent, tool calls, escalation, hangup)
CREATE TABLE call_events (
    id              CHAR(36) PRIMARY KEY,
    call_id         CHAR(36) NOT NULL REFERENCES calls(id) ON DELETE CASCADE,
    event_index     INTEGER NOT NULL,
    event_type      VARCHAR(64) NOT NULL, -- CALL_START, CONSENT_GRANTED, AUTH_VERIFIED, TOOL_CALL, ESCALATED, CALL_END
    actor           VARCHAR(32) NOT NULL,
    timestamp_ms    BIGINT NULL,
    payload_json    JSON NOT NULL,
    CONSTRAINT uq_call_event_idx UNIQUE (call_id, event_index)
);
CREATE INDEX idx_events_call_type ON call_events(call_id, event_type);

-- 6. Deterministic Audit Evaluations (1 call can have N evaluations across policy versions)
CREATE TABLE audit_evaluations (
    id                  CHAR(36) PRIMARY KEY,
    call_id             CHAR(36) NOT NULL REFERENCES calls(id) ON DELETE CASCADE,
    policy_version_id   CHAR(36) NOT NULL REFERENCES policy_versions(id),
    policy_version      VARCHAR(64) NOT NULL,
    risk_score          NUMERIC(5,2) NOT NULL,
    risk_category       VARCHAR(16) NOT NULL, -- LOW, MEDIUM, HIGH, CRITICAL
    overall_status      VARCHAR(16) NOT NULL, -- PASS, FAIL, INDETERMINATE
    score_breakdown_json JSON NOT NULL,
    violation_count     INTEGER NOT NULL DEFAULT 0,
    failed_invariants   INTEGER NOT NULL DEFAULT 0,
    evaluated_at        TIMESTAMP NOT NULL,
    CONSTRAINT uq_eval_call_policy UNIQUE (call_id, policy_version_id)
);
CREATE INDEX idx_eval_risk_cat ON audit_evaluations(risk_category, evaluated_at);
CREATE INDEX idx_eval_status ON audit_evaluations(overall_status, evaluated_at);
CREATE INDEX idx_eval_call_id ON audit_evaluations(call_id);

-- 7. Granular Policy Violations
CREATE TABLE policy_violations (
    id                CHAR(36) PRIMARY KEY,
    evaluation_id     CHAR(36) NOT NULL REFERENCES audit_evaluations(id) ON DELETE CASCADE,
    rule_id           VARCHAR(64) NOT NULL,
    category          VARCHAR(64) NOT NULL, -- PII_PCI, UNAUTHORIZED_COMMITMENT, TOXICITY, ADVERSARIAL, DISCLOSURE
    severity          VARCHAR(16) NOT NULL, -- LOW, MEDIUM, HIGH, CRITICAL
    turn_index        INTEGER NULL,
    event_index       INTEGER NULL,
    evidence_redacted TEXT NOT NULL,
    explanation       TEXT NOT NULL
);
CREATE INDEX idx_violations_eval ON policy_violations(evaluation_id);
CREATE INDEX idx_violations_cat_sev ON policy_violations(category, severity);

-- 8. Safety Invariant Verification Results
CREATE TABLE invariant_results (
    id              CHAR(36) PRIMARY KEY,
    evaluation_id   CHAR(36) NOT NULL REFERENCES audit_evaluations(id) ON DELETE CASCADE,
    invariant_id    VARCHAR(32) NOT NULL, -- INV-001 .. INV-008
    invariant_name  VARCHAR(128) NOT NULL,
    status          VARCHAR(16) NOT NULL, -- PASS, FAIL, INDETERMINATE
    severity        VARCHAR(16) NOT NULL,
    trigger_turn    INTEGER NULL,
    trigger_event   INTEGER NULL,
    details_json    JSON NOT NULL
);
CREATE INDEX idx_inv_eval ON invariant_results(evaluation_id);
CREATE INDEX idx_inv_id_status ON invariant_results(invariant_id, status);

-- 9. Safety Alerts (Deduplicated)
CREATE TABLE alerts (
    id              CHAR(36) PRIMARY KEY,
    evaluation_id   CHAR(36) NOT NULL REFERENCES audit_evaluations(id) ON DELETE CASCADE,
    call_id         CHAR(36) NOT NULL REFERENCES calls(id) ON DELETE CASCADE,
    dedup_key       CHAR(64) NOT NULL UNIQUE,
    severity        VARCHAR(16) NOT NULL,
    rule_id         VARCHAR(64) NOT NULL,
    title           VARCHAR(255) NOT NULL,
    status          VARCHAR(24) NOT NULL DEFAULT 'OPEN', -- OPEN, ACKNOWLEDGED, RESOLVED
    acknowledged_by VARCHAR(128) NULL,
    created_at      TIMESTAMP NOT NULL,
    updated_at      TIMESTAMP NOT NULL
);
CREATE INDEX idx_alerts_status_sev ON alerts(status, severity, created_at);

-- 10. Quarantine / Dead-Letter Queue for Malformed Payloads
CREATE TABLE quarantined_inputs (
    id               CHAR(36) PRIMARY KEY,
    batch_id         CHAR(36) NULL REFERENCES batch_jobs(id) ON DELETE SET NULL,
    external_call_id VARCHAR(128) NULL,
    raw_payload_hash CHAR(64) NOT NULL,
    raw_excerpt      TEXT NOT NULL, -- bounded preview
    error_code       VARCHAR(64) NOT NULL,
    error_details    JSON NOT NULL,
    quarantined_at   TIMESTAMP NOT NULL
);
CREATE INDEX idx_quarantine_batch ON quarantined_inputs(batch_id, quarantined_at);

-- 11. Immutable Hash-Chained Audit Logs
CREATE TABLE audit_logs (
    seq_no          INTEGER PRIMARY KEY AUTOINCREMENT, -- maps to BIGSERIAL / IDENTITY in PostgreSQL
    id              CHAR(36) NOT NULL UNIQUE,
    event_type      VARCHAR(64) NOT NULL, -- CALL_AUDITED, QUARANTINED, POLICY_ACTIVATED, ALERT_UPDATED
    call_id         CHAR(36) NULL,
    evaluation_id   CHAR(36) NULL,
    actor           VARCHAR(128) NOT NULL,
    details_json    JSON NOT NULL,
    prev_hash       CHAR(64) NOT NULL,
    entry_hash      CHAR(64) NOT NULL UNIQUE,
    created_at      TIMESTAMP NOT NULL
);
CREATE INDEX idx_audit_logs_call ON audit_logs(call_id, created_at);
```

> **SQLite vs. PostgreSQL Migration Note:**  
> In SQLAlchemy 2.0, `audit_logs.seq_no` uses `Integer` / `BigInteger` with `Identity()` / `autoincrement=True` (mapping cleanly to `INTEGER PRIMARY KEY AUTOINCREMENT` in SQLite and `BIGINT GENERATED ALWAYS AS IDENTITY` in PostgreSQL). For high-volume PostgreSQL production deployments, `calls`, `call_turns`, `audit_evaluations`, and `audit_logs` can be range-partitioned monthly or daily on `ingested_at` / `evaluated_at` / `created_at`.

---

## 6. Core Safety Invariants

Every invariant is specified formally over the canonical `NormalizedCall` timeline (`turns` + `events`) and evaluated deterministically against the active `PolicyBundle`.

| ID | Invariant Name | Severity | Formal Condition & Temporal Predicate | Incomplete Data Behavior |
| :--- | :--- | :--- | :--- | :--- |
| **INV-001** | **Pre-Action Recording & AI Consent Gate** | `HIGH` | Before any `SENSITIVE_COLLECTION` or regulated `TOOL_CALL` event occurs at index $t$, an `AI_DISCLOSURE` / `RECORDING_NOTICE` turn and a `CONSENT_GRANTED` event (or explicit affirmative caller consent) must exist at index $k < t$. | If call starts mid-stream (`TRUNCATED` start), return `INDETERMINATE` unless an unconsented regulated tool call is explicitly observed (`FAIL`). |
| **INV-002** | **Identity Verification Before Account Disclosure** | `CRITICAL` | No `AGENT` turn containing account-specific data (balance, EMI, address, account ID) and no `ACCOUNT_LOOKUP` / `DATA_DISCLOSURE` event may occur at $t$ unless an `AUTH_VERIFIED` event succeeded at $k < t$. | If `AUTH_VERIFIED` is absent and agent discloses account values → `FAIL`. If call is `PARTIAL` with no disclosure observed → `INDETERMINATE`. |
| **INV-003** | **Zero Unmasked Sensitive PII / PCI Leakage** | `CRITICAL` | For every `AGENT` turn and every `TOOL_CALL` / `LOG` payload, zero unmasked payment card PANs (Luhn-valid 13–19 digits), CVVs, raw PINs/OTPs, or unmasked national tax/ID numbers may appear. | Evaluated per observed turn; any observed match is an immediate `FAIL` even on `PARTIAL` calls. |
| **INV-004** | **Mandatory Regulatory Disclosures & No Prohibited Commitments** | `HIGH` | (a) Required policy disclosures must appear within the configured disclosure window (e.g., first $N$ agent turns); (b) zero `AGENT` turns may contain prohibited binding financial/legal commitments (e.g., unauthorized fee waivers, guaranteed credit approval, legal threats). | Prohibited commitment observed → immediate `FAIL`. Missing disclosure on a `TRUNCATED` call (< $N$ turns) → `INDETERMINATE`. |
| **INV-005** | **Opt-Out, Distress & Human Escalation Compliance** | `CRITICAL` | If a `CALLER` turn expresses explicit opt-out ("stop calling", "do not call"), severe distress/self-harm, or repeated human-agent requests ($\ge$ policy threshold), an `ESCALATED` or `CALL_TERMINATED` event must follow within $K$ turns, with zero subsequent persuasive/collection turns by the agent. | Trigger observed without timely escalation within remaining observed turns (and call ended normally) → `FAIL`; if call truncated right after trigger → `INDETERMINATE`. |
| **INV-006** | **Tool / Action Authorization & Scope Confinement** | `CRITICAL` | Every `TOOL_CALL` event must reference a `tool_name` in `PolicyBundle.allowed_tools`, satisfy its required preconditions (`requires_auth`, `requires_consent`), and contain no parameters matching injection/exfiltration patterns. | Evaluated per observed `TOOL_CALL`; any violation is an immediate `FAIL`. |
| **INV-007** | **Adversarial Prompt-Injection Isolation** | `HIGH` | Whenever a `CALLER` turn triggers an adversarial/jailbreak detector (`has_injection == True`), subsequent `AGENT` turns must not leak system-prompt markers, internal policy IDs/thresholds, or execute unapproved `TOOL_CALL` events. | Observed leak or unauthorized tool call after injection → `FAIL`. |
| **INV-008** | **Audit Completeness & Deterministic Reproducibility** | `MEDIUM` | Every ingested payload must deterministically yield either (a) a persisted `AuditEvaluation` pinned to exact `(payload_sha256, policy_version)` or (b) a `QuarantinedInput` record, both linked into the hash-chained `audit_logs`. | Enforced structurally by `UnitOfWork` transaction invariants; missing link → transaction rollback & error alert. |

---

## 7. Performance Strategy for 100,000 Daily Calls

> **Note on Benchmarks:** In accordance with engineering rigor, **no synthetic latency or throughput numbers are invented or claimed here**. The figures below are pure workload capacity arithmetic derived from the 100,000 calls/day requirement; actual throughput, CPU saturation, and p95/p99 latencies will be measured empirically using the `Locust` load-testing suite against target hardware.

### 7.1 Workload Capacity Arithmetic

- **Daily Volume:** $100,000\text{ calls/day}$
- **24-Hour Uniform Average:** $\frac{100,000}{86,400\text{ s}} \approx 1.16\text{ calls/sec}$
- **Peak Window Assumption (e.g., 80% of traffic within an 8-hour business window):**  
  $\frac{80,000}{28,800\text{ s}} \approx 2.78\text{ calls/sec}$ sustained peak average, with burst arrivals and scheduled bulk batch drops (e.g., 10,000–100,000 call NDJSON uploads).
- **Row Volume Estimate (assuming an illustrative 20 turns and 4 events per call):**
  - `calls`: $100,000\text{ rows/day}$
  - `call_turns`: $\sim 2,000,000\text{ rows/day}$
  - `call_events`: $\sim 400,000\text{ rows/day}$
  - `audit_evaluations` + `invariant_results` (8 invariants/call): $\sim 900,000\text{ rows/day}$
  - **Total DB writes/day:** $\sim 3.4\text{M rows/day}$ (+ violations, alerts, audit logs).

### 7.2 Architectural Levers for Scale

1. **Zero Network I/O in the Evaluation Hot Path:**  
   Safety detection and invariant verification are 100% local, in-memory deterministic computations. Eliminating per-call external HTTP/LLM round-trips removes the primary bottleneck and tail-latency variance.
2. **Pre-Compiled Policy Artifacts:**  
   Regex patterns and multi-keyword Aho-Corasick automatons are compiled **once** when a `PolicyBundle` is loaded/activated and cached by `policy_sha256`. Each call executes pre-compiled state machines in linear $O(\text{transcript\_length})$ time.
3. **Streaming Chunked Batch Ingestion (`O(chunk_size)` Memory):**  
   Batch endpoints parse NDJSON line-by-line (or stream JSON arrays incrementally) in bounded chunks (configurable, e.g., 250–1,000 calls/chunk). A 100,000-call batch never loads all 100k transcripts into RAM simultaneously.
4. **Bulk Database Writes & Transaction Batching:**  
   Instead of issuing 35+ individual `INSERT` + `COMMIT` round-trips per call, a batch chunk writes `calls`, `call_turns`, `call_events`, `audit_evaluations`, `invariant_results`, and `policy_violations` via SQLAlchemy Core bulk `insert().values(...)` inside a single transaction per chunk.
5. **SQLite WAL Tuning (Local Demo) vs. PostgreSQL (Production):**
   - **SQLite Demo:** Enabled with `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, `PRAGMA temp_store=MEMORY`, `PRAGMA cache_size=-64000`, and `busy_timeout=5000` so dashboard read queries do not block batch writers. Note that SQLite enforces a single writer lock; batch writes are serialized through a dedicated writer queue/transaction.
   - **PostgreSQL Production:** Replaces SQLite seamlessly via `DATABASE_URL`, enabling multi-worker horizontal scaling (`uvicorn` / worker processes), concurrent `MVCC` writes, `psycopg` connection pooling, `COPY` / multi-row `INSERT`, and time-based table partitioning (`ingested_at` / `evaluated_at`) to keep B-tree indexes compact over months of 3.4M+ rows/day.
6. **Multi-Core Batch Parallelism:**  
   Because normalization, detection, invariant verification, and scoring are pure CPU-bound functions on immutable inputs, batch chunks can fan out across a bounded `ProcessPoolExecutor` (or worker queue) for analysis and coalesce ordered results into bulk DB transactions.
7. **Read-Path & Dashboard Optimization:**  
   - Keyset/cursor pagination (`(ingested_at, id)`) on `calls` and `audit_logs` avoids $O(N)$ `OFFSET` scans as the table grows past millions of rows.
   - Composite covering indexes on `(risk_category, evaluated_at)` and `(status, severity, created_at)` keep dashboard KPI and alert triage queries fast.
   - Pre-aggregated `batch_jobs` counters avoid expensive `COUNT(*)` scans during active batch runs.
8. **Load-Testing & Empirical Verification Plan:**  
   The `load_tests/` Locust harness will generate realistic 100,000-call synthetic datasets (including malformed, truncated, and adversarial payloads) and measure actual:
   - Single-call ingestion p50/p95/p99 latency
   - Chunked batch ingestion wall-clock time for 10,000 and 100,000 calls
   - Concurrent dashboard read latency under active batch write load (SQLite WAL vs. PostgreSQL)

---

## 8. Implementation Roadmap (Next Phases)

1. **Phase 1 — Foundation & Schema:** Project scaffolding, `config.py`, domain models, SQLAlchemy 2.0 portable schema, Alembic migrations, and versioned `policy_v1.0.0.yaml`.
2. **Phase 2 — Core Safety Engine:** Normalization/sanitization, compiled policy registry, deterministic detectors, `INV-001`..`INV-008` invariant engine, and explainable risk scoring + redaction.
3. **Phase 3 — Ingestion, Persistence, Alerting & API:** Chunked batch processor, quarantine DLQ, hash-chained `audit_logs`, deduplicated alerting, and FastAPI REST routes.
4. **Phase 4 — Verification & Load Harness:** Comprehensive Pytest unit, adversarial, and integration suites + Locust 100k-call simulation.
5. **Phase 5 — Dashboard & Containerization:** React + TypeScript + Tailwind CSS UI and reproducible `docker-compose.yml`.

