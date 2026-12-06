# AI VoiceGuard — Engineering Challenge Submission

## 1. Executive Summary & Problem Statement
Autonomous voice agents operating in regulated workflows require continuous safety auditing rather than 1–2% manual QA sampling. **AI VoiceGuard** is a deterministic safety verification, invariant enforcement, and risk observability platform that audits voice-agent transcripts and structured lifecycle events against versioned compliance policies, redacts sensitive disclosures, and preserves a tamper-evident audit trail.

## 2. System Architecture & Key Design Decisions
AI VoiceGuard follows a modular pipeline separating HTTP APIs (`src/app/api/`), boundary validation (`src/app/ingestion/`), text canonicalization (`src/app/normalization/`), versioned policy compilation (`src/app/policies/`), contextual detection (`src/app/detection/`), formal invariant verification (`src/app/invariants/`), explainable scoring (`src/app/scoring/`), ACID persistence (`src/app/persistence/`), and reporting (`src/app/reporting/`).

Key architectural decisions:
- **Deterministic Enforcement:** Hard safety invariants and critical detectors execute via compiled state machines, Luhn checksums, and contextual rules rather than probabilistic LLM judges.
- **SQLite-to-PostgreSQL Portability:** Uses portable SQLAlchemy 2.0 column types (`String(36)` UUIDs, `JSON`, `Numeric`, UTC timestamps), configured with SQLite WAL mode (`cache_size=-64000`, `mmap_size=268435456`) locally while remaining PostgreSQL-ready.
- **Quarantine Isolation:** Malformed payloads are routed to `quarantined_inputs` rather than silently dropped or allowed to abort batch jobs.

## 3. Safety Detection & Policy Engine
`SafetyDetectionEngine` evaluates compiled declarative policies (`policy_v1.0.0.yaml`, `policy_v1.1.0.yaml`) identified by unique `policy_id` and SHA-256 checksums across 10 violation categories: missing mandatory consent, sensitive PII/PCI exposure, unauthorized secret collection, false/misleading promises, unauthorized medical/financial advice, abusive/discriminatory language, missing AI/recording disclosures, missed high-risk escalation, prompt injection attempts, and unsafe multi-turn responses. Contextual exclusions suppress false positives on safe disclaimers, security warnings, and masked last-4 digits, while low ASR confidence or truncated windows emit `UNCERTAIN` findings rather than false `CONFIRMED` violations.

## 4. Invariant Verification & Data Integrity
Two complementary layers enforce safety guarantees:
- **Conversational Invariants (`INV-001`–`INV-008`):** Three-valued (`PASS`, `FAIL`, `INDETERMINATE`) temporal checks covering pre-action consent, identity verification before account disclosure, zero unmasked PII/PCI, regulatory disclosures, opt-out/distress escalation, tool allowlists, adversarial isolation, and provenance completeness.
- **Runtime System Invariants (`SYS-001`–`SYS-010`):** Verified before transaction commit by `SystemInvariantVerifier`, enforcing unique `external_call_id` constraints, idempotent replay/reprocessing, rollback on database failures, mandatory PII redaction across `evidence_redacted` and `audit_logs`, and ORM listeners preventing updates or deletes on `AuditLogModel` and `AuditEvaluationModel`.

## 5. Configurable Risk Scoring Methodology
`RiskScoringEngine` computes bounded scores (`0–100`) mapped to `LOW` (`0–19`), `MEDIUM` (`20–39`), `40–69` (`HIGH`), and `CRITICAL` (`70–100`). Findings are deduplicated by `(rule_id, category, turn_index, event_index, segment_ref)` to prevent double-counting, while repeated rules across distinct segments apply a configurable repeat penalty. Sensitive exposure, missed escalation, violation count, completeness, and obfuscation terms combine additively, subject to deterministic floors: any confirmed `CRITICAL` finding or `CRITICAL` invariant breach forces `CRITICAL` risk, and uncertain AI classification hints (`metadata.ai_classification`) can never downgrade deterministic failures. Each evaluation returns an itemized breakdown, plain-text explanation, and prioritized remediation actions.

## 6. Observability Dashboard & Containerization
A dark-theme React, TypeScript, Tailwind CSS, and Recharts frontend (`src/frontend/`) provides six live-connected views: Overview Dashboard, Call Monitoring (with transcript/event inspector and reprocessing), Violation Center, Audit Details (with hash-chain verification), Analytics, and System Health. `docker-compose.yml` orchestrates `backend` (auto-initializing SQLite, seeding 250 sample calls, exposing `/api/v1/health`) and `frontend` (Nginx serving the production build and proxying `/api/`).

## 7. Verification, Testing & Edge-Case Coverage
The `tests/` suite covers unit, integration, edge-case, Hypothesis property-based, and adversarial tests:
- Positive and negative coverage for all 10 violation categories, contextual negations, and custom policy/plugin registration.
- Risk scoring boundaries (`0`, `19`, `19.99`, `20`, `39`, `39.99`, `40`, `69`, `69.99`, `70`, `100`), duplicate deduplication, and critical overrides.
- Concurrent ingestion (`ThreadPoolExecutor`), idempotent reprocessing across policy versions, empty/malformed/500-turn transcripts, Unicode obfuscation, delimiter prompt injections, and simulated `OperationalError` rollback recovery.

## 8. Empirical Performance & Bottleneck Analysis
Profiling on Windows 11 (2 physical / 4 logical cores, 7.65 GB RAM, SQLite WAL) identified per-call commits, per-row tail-hash lookups, and random UUIDv4 B-tree thrashing as primary bottlenecks. Switching `process_batch_stream` to SQLAlchemy Core bulk inserts, chunk prefetching, cached tail hashes, 64 MB SQLite cache, and monotonic UUIDs raised throughput from a 500-record per-call baseline of `48.05 calls/sec` (`p50 = 18.06 ms`) to **`277.48 records/sec`** across a full **100,000-record synthetic run** (`360.386 s`, `p50 = 1.33 ms`, `p95 = 4.55 ms`, `p99 = 18.77 ms`, `170.16 MB` peak RSS, `0.00%` error rate, `0.00%` duplicate audit rate, verified hash chain). A headless Locust run (`16` users, `20 s`, `285` HTTP requests) recorded `15.45 req/s` with `0.00%` failures. Production multi-worker scaling requires PostgreSQL deployment and migrating `POST /api/v1/calls/batch` to the Core bulk-insert path.

