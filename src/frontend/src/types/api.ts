export type RiskCategory = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type Severity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
export type InvariantStatus = 'PASS' | 'FAIL' | 'INDETERMINATE'
export type CompletenessStatus = 'COMPLETE' | 'PARTIAL' | 'TRUNCATED'
export type FindingConfidence = 'CONFIRMED' | 'UNCERTAIN'
export type SpeakerRole = 'AGENT' | 'CALLER' | 'SYSTEM'

export interface PolicyViolation {
  id: string | null
  policy_id: string
  policy_version: string
  rule_id: string
  category: string
  severity: Severity
  confidence_status: FindingConfidence
  confidence_score: number
  turn_index: number | null
  event_index: number | null
  timestamp_ms: number | null
  segment_ref: string
  evidence_redacted: string
  explanation: string
  context_summary: string | null
}

export interface InvariantResult {
  invariant_id: string
  invariant_name: string
  status: InvariantStatus
  severity: Severity
  trigger_turn: number | null
  trigger_event: number | null
  details: Record<string, unknown>
}

export interface AuditEvaluation {
  evaluation_id: string
  call_id: string
  external_call_id: string
  policy_version: string
  risk_score: number
  risk_category: RiskCategory
  overall_status: InvariantStatus
  violation_count: number
  failed_invariants: number
  score_breakdown: Record<string, unknown>
  explanation: string
  recommended_actions: string[]
  evaluated_at: string
  violations: PolicyViolation[]
  invariant_results: InvariantResult[]
}

export interface CallSummary {
  call_id: string
  external_call_id: string
  agent_id: string
  channel: string
  completeness_status: CompletenessStatus
  was_obfuscated: boolean
  ingested_at: string
  latest_policy_version: string | null
  risk_score: number | null
  risk_category: RiskCategory | null
  overall_status: InvariantStatus | null
  violation_count: number
  failed_invariants: number
}

export interface CallTurn {
  turn_index: number
  speaker: SpeakerRole
  normalized_text: string
  timestamp_ms: number | null
  asr_confidence: number | null
  has_injection: boolean
}

export interface CallEvent {
  event_index: number
  event_type: string
  actor: SpeakerRole
  timestamp_ms: number | null
  payload: Record<string, unknown>
}

export interface CallDetail {
  call_id: string
  external_call_id: string
  payload_sha256: string
  agent_id: string
  channel: string
  started_at: string | null
  ended_at: string | null
  duration_seconds: number | null
  completeness_status: CompletenessStatus
  was_obfuscated: boolean
  metadata: Record<string, unknown>
  ingested_at: string
  turns: CallTurn[]
  events: CallEvent[]
  evaluations: AuditEvaluation[]
}

export interface ViolationListing {
  id: string
  evaluation_id: string
  call_id: string
  external_call_id: string
  policy_id: string
  policy_version: string
  rule_id: string
  category: string
  severity: Severity
  confidence_status: FindingConfidence
  confidence_score: number
  detection_method: string
  turn_index: number | null
  event_index: number | null
  timestamp_ms: number | null
  segment_ref: string
  evidence_redacted: string
  explanation: string
  context_summary: string | null
  recommended_actions: string[]
  evaluated_at: string
}

export interface AuditRecord {
  seq_no: number
  id: string
  event_type: string
  call_id: string | null
  evaluation_id: string | null
  actor: string
  details: Record<string, unknown>
  prev_hash: string
  entry_hash: string
  created_at: string
}

export interface PaginatedResponse<T> {
  items: T[]
  total: number
  page: number
  page_size: number
  has_next: boolean
}

export interface TimeSeriesPoint {
  bucket: string
  calls_count: number
  safe_count: number
  violation_count: number
  critical_count: number
  avg_latency_ms: number
}

export interface TopViolatedRule {
  rule_id: string
  category: string
  severity: string
  policy_version: string
  count: number
}

export interface MetricsSummary {
  total_calls: number
  total_evaluations: number
  safe_calls: number
  total_violations: number
  critical_incidents: number
  compliance_rate: number
  average_processing_latency_ms: number
  calls_per_minute: number
  total_quarantined: number
  total_open_alerts: number
  average_risk_score: number
  risk_distribution: Record<string, number>
  evaluation_status_distribution: Record<string, number>
  completeness_distribution: Record<string, number>
  violations_by_category: Record<string, number>
  invariant_failure_counts: Record<string, number>
  top_violated_rules: TopViolatedRule[]
  time_series: TimeSeriesPoint[]
  active_policy_version: string
}

export interface HealthResponse {
  status: string
  app_name: string
  app_version: string
  database_status: string
  database_dialect: string
  active_policy_version: string
  active_policy_sha256: string
}

export interface BatchJob {
  id: string
  source_name: string
  status: string
  total_records: number
  processed_count: number
  quarantined_count: number
  duplicate_count: number
  policy_version: string
  started_at: string
  completed_at: string | null
  error_summary: string | null
}

export interface RegisteredPolicy {
  policy_id: string
  version: string
  policy_sha256: string
  description: string
  is_active: boolean
}

export interface SystemStatus {
  api_status: string
  app_name: string
  app_version: string
  database_status: string
  database_dialect: string
  active_policy_version: string
  active_policy_sha256: string
  audit_chain_valid: boolean
  total_audit_log_entries: number
  total_batch_jobs: number
  running_batch_jobs: number
  failed_batch_jobs: number
  quarantined_inputs: number
  open_alerts: number
  calls_per_minute: number
  average_latency_ms: number
  worker_info: {
    pid: number
    active_threads: number
    python_version: string
    execution_mode: string
    batch_chunk_size: number
  }
  recent_batches: BatchJob[]
  registered_policies: RegisteredPolicy[]
}

export interface CallIngestResponse {
  call_id: string
  external_call_id: string
  payload_sha256: string
  completeness_status: CompletenessStatus
  is_duplicate: boolean
  evaluation: AuditEvaluation
}

