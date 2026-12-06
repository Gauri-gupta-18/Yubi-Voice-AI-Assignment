import type {
  AuditRecord,
  CallDetail,
  CallIngestResponse,
  CallSummary,
  HealthResponse,
  MetricsSummary,
  PaginatedResponse,
  SystemStatus,
  ViolationListing,
} from '../types/api'

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || '/api/v1'

export class ApiClientError extends Error {
  status: number
  errorCode: string

  constructor(status: number, errorCode: string, message: string) {
    super(message)
    this.status = status
    this.errorCode = errorCode
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    ...init,
  })

  if (!res.ok) {
    let message = `HTTP ${res.status}`
    let code = `HTTP_${res.status}`
    try {
      const errBody = (await res.json()) as { message?: string; detail?: string; error_code?: string }
      message = errBody.message || errBody.detail || message
      code = errBody.error_code || code
    } catch {
      // ignore non-JSON error body
    }
    throw new ApiClientError(res.status, code, message)
  }

  return (await res.json()) as T
}

function buildQuery(params: Record<string, string | number | undefined | null>): string {
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v).trim() !== '') {
      qs.set(k, String(v))
    }
  }
  const str = qs.toString()
  return str ? `?${str}` : ''
}

export const voiceGuardApi = {
  getHealth(): Promise<HealthResponse> {
    return requestJson<HealthResponse>('/health')
  },

  getMetrics(): Promise<MetricsSummary> {
    return requestJson<MetricsSummary>('/metrics')
  },

  getSystemStatus(): Promise<SystemStatus> {
    return requestJson<SystemStatus>('/system/status')
  },

  listCalls(params: {
    page?: number
    page_size?: number
    risk_category?: string
    overall_status?: string
    agent_id?: string
    search?: string
  }): Promise<PaginatedResponse<CallSummary>> {
    return requestJson<PaginatedResponse<CallSummary>>(`/calls${buildQuery(params)}`)
  },

  getCallDetail(callId: string): Promise<CallDetail> {
    return requestJson<CallDetail>(`/calls/${encodeURIComponent(callId)}`)
  },

  reprocessCall(callId: string, policyVersion?: string): Promise<CallIngestResponse> {
    return requestJson<CallIngestResponse>(
      `/calls/${encodeURIComponent(callId)}/reprocess${buildQuery({ policy_version: policyVersion })}`,
      { method: 'POST' },
    )
  },

  ingestCall(payload: Record<string, unknown>): Promise<CallIngestResponse> {
    return requestJson<CallIngestResponse>('/calls/ingest', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  listViolations(params: {
    page?: number
    page_size?: number
    severity?: string
    category?: string
    policy_version?: string
    rule_id?: string
    call_id?: string
  }): Promise<PaginatedResponse<ViolationListing>> {
    return requestJson<PaginatedResponse<ViolationListing>>(`/violations${buildQuery(params)}`)
  },

  listAudits(params: {
    page?: number
    page_size?: number
    event_type?: string
    call_id?: string
  }): Promise<PaginatedResponse<AuditRecord>> {
    return requestJson<PaginatedResponse<AuditRecord>>(`/audits${buildQuery(params)}`)
  },
}

