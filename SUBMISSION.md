# AI VoiceGuard — Engineering Challenge Submission

**Submission Header:** Problem 4 — AI Voice Agent Safety & Invariant Verification (AI VoiceGuard)  
**Candidate Name:** Gauri Gupta  
**Institution & Roll Identifier:** VIT BHOPAL UNIVERSITY | 23BHI10001  
**GitHub Repository Link:** https://github.com/Gauri-gupta-18/Yubi-Voice-AI-Assignment  
**Target Commit Hash:** Code snapshot `4555077` (final header update on `main`)

---

## 1. Problem Definition
Autonomous voice agents in regulated domains risk regulatory breaches, unmasked PII/PCI exposure, unauthorized commitments, and prompt injection. Manual QA covers only 1–2% of calls. The challenge requires auditing 100,000 daily calls deterministically against versioned policies, enforcing critical safety invariants, preventing duplicate/corrupt audit records, and surfacing actionable observability without probabilistic drift.

## 2. Solution Approach & Use Case
**User Workflow:** (1) Platforms submit single calls (`POST /api/v1/calls/ingest`) or batches (`POST /api/v1/calls/batch`). (2) Malformed payloads route to `quarantined_inputs`. (3) Normalization strips Unicode obfuscation (`\u200b`, `\u202e`), orders turns/events chronologically, and tags completeness (`COMPLETE`, `PARTIAL`, `TRUNCATED`). (4) Compiled policies detect 10 violation categories and verify `INV-001`–`INV-008`. (5) `RiskScoringEngine` assigns bounded scores (`0–100`) and remediation actions. (6) Operators inspect calls and hash-chained audits in the dashboard.

**Decision Rationale:** Core invariants and detectors execute deterministically in-process rather than via external LLM calls on the hot path, guaranteeing bit-identical reproducibility, low latency, and prompt-injection immunity.

## 3. User Interface Design
A dark-theme React, TypeScript, Tailwind CSS, and Recharts UI (`src/frontend/`) exposes six live API-backed pages: **Overview Dashboard** (KPIs, compliance rate, latency, calls/min, live ingestor), **Call Monitoring** (searchable table, transcript/event inspector, policy reprocessing), **Violation Center** (severity/policy filters, redacted evidence, remediation), **Audit Details** (hash-chain verification, invariant traces, score breakdown), **Analytics** (Recharts volume, risk, and latency trends), and **System Health** (API/DB health, batch queue, worker telemetry).

## 4. System Architecture & Technical Approach
**Formulation:** Safety verification runs over a joint turn-event timeline using three-valued logic (`PASS`, `FAIL`, `INDETERMINATE`). Scoring computes `final_score = min(100, max(0, additive_score, floor_applied))`, summing category-capped severity weights (deduplicated by `(rule_id, category, turn, event, segment)` with repeat penalties across distinct segments), count bonus, sensitive-exposure and missed-escalation surcharges, and completeness/obfuscation penalties.

**Primitives:** Regexes compile once per SHA-256 `PolicyBundle`. Bulk ingestion (`process_batch_stream`) uses SQLAlchemy Core `insert()`, `WHERE external_call_id IN (...)` prefetching, `_monotonic_uuid()` keys for sequential B-tree inserts, and SQLite WAL (`cache_size=-64000`, `mmap_size=268435456`).

## 5. Invariants, Concurrency & Edge Conditions
**Invariants:** `INV-001`–`INV-008` verify consent, pre-disclosure auth, zero unmasked PAN/CVV/SSN/OTP, disclosures/commitments, opt-out/distress escalation, tool allowlists, injection isolation, and provenance. `SystemInvariantVerifier` (`SYS-001`–`SYS-010`) enforces unique `external_call_id`, idempotent replays/reprocessing, mandatory PII redaction (`scrub_sensitive_text`), `CRITICAL` floors (`>=85.0`) un-overridable by uncertain AI hints, and ORM listeners preventing `AuditLogModel`/`AuditEvaluationModel` mutations.

**Concurrency & Edge Cases:** `threading.RLock()` and `IntegrityError` recovery prevent hash-chain forks and duplicates under parallel requests. Pytest and Hypothesis validate conflicts, malformed/empty/500-turn transcripts, Unicode obfuscation, delimiter injections, and simulated `OperationalError` rollbacks.

## 6. Empirical Benchmarks & Performance Metrics
**Environment:** Windows 11 (`Intel64`, 2c/4t, `7.65 GB` RAM), Python `3.12.8`, SQLite WAL, seeded generator (`src/scripts/data_generator.py`, `seed=42`, mixed safe/violating/adversarial/80-turn/duplicate/malformed payloads).

- **Baseline (500-record per-call commit):** `10.406 s`, `48.05 calls/sec`, `p50 = 18.06 ms`, `p95 = 38.19 ms`, `p99 = 70.19 ms`.
- **100,000-Record Stream (`chunk_size=1000`):** `360.386 s` (**`277.48 rec/s`**; `94,001` audited, `3,991` duplicates skipped, `2,008` quarantined, `0` failed), `p50 = 1.33 ms`, `p95 = 4.55 ms`, `p99 = 18.77 ms`, `69.92%` avg / `100.2%` peak CPU, `170.16 MB` peak RSS, `0.00%` error/duplicate-audit rate, `19,725` invariant failures, verified hash chain.
- **Locust (`16` users, `20 s`):** `285` requests, `0.00%` failures, `15.45 req/s` (`GET /audits` `p50=29ms`, `POST /ingest [safe]` `p50=240ms`, `POST /batch [25-calls]` `p50=5000ms`).
- **Tests:** `54/54` Pytest passed (`19.82 s`); Vite/TypeScript build passed (`19.56 s`).

## 7. Trade-Off Analysis & Scalability Limits
- **Determinism vs. Recall:** Contextual rules eliminate LLM latency/injection risk but miss novel paraphrasing unless extended via `custom_rules` or `DetectorPlugin`.
- **10× Bottlenecks & Remediation:** (1) SQLite single-writer `_write_lock` blocks multi-worker writes—use PostgreSQL MVCC and range partitioning. (2) `POST /api/v1/calls/batch` commits per item (`5000 ms` p50)—route through `process_batch_stream`. (3) `GET /api/v1/system/status` scans all audit rows—move `verify_chain` to async checkpoints.

## 8. AI Assistance Audit Log (Mandatory)
**Tools Used:** Antigravity IDE assistant (Gemini model) for scaffolding, test generation, and profiling.

**Diagnosed Bugs & Fixes:**
1. **Context-Window PII Leakage:** `redact_match()` masked only the PAN span while leaving an adjacent SSN in the `24`-char prefix, and `UNSAFE-RESP-INJ` saved raw turn excerpts. Caught by unit tests and `SYS-006`; fixed using `scrub_sensitive_text()`.
2. **Regex Miss & B-Tree Thrashing:** `ADVICE-FIN-001` missed multi-clause advice (`"stop taking insulin and put all savings into crypto"`), and UUIDv4 keys stalled 100k SQLite inserts; fixed via split clauses, 64 MB cache, and `_monotonic_uuid()`.
