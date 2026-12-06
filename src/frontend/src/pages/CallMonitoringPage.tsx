import { useCallback, useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, Eye, Search } from 'lucide-react'
import { voiceGuardApi } from '../api/client'
import type { CallSummary } from '../types/api'
import { RiskBadge, StatusBadge } from '../components/Badges'
import { EmptyState, ErrorBanner, LoadingState, formatUtc } from '../components/StateViews'

interface CallMonitoringPageProps {
  refreshToken: number
  onInspectCall: (callId: string) => void
}

export function CallMonitoringPage({ refreshToken, onInspectCall }: CallMonitoringPageProps) {
  const [calls, setCalls] = useState<CallSummary[]>([])
  const [total, setTotal] = useState(0)
  const [hasNext, setHasNext] = useState(false)
  const [page, setPage] = useState(1)
  const pageSize = 15

  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [riskFilter, setRiskFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedSearch(search)
      setPage(1)
    }, 250)
    return () => clearTimeout(t)
  }, [search])

  const loadCalls = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await voiceGuardApi.listCalls({
        page,
        page_size: pageSize,
        search: debouncedSearch,
        risk_category: riskFilter,
        overall_status: statusFilter,
      })
      setCalls(res.items)
      setTotal(res.total)
      setHasNext(res.has_next)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load calls')
    } finally {
      setLoading(false)
    }
  }, [page, debouncedSearch, riskFilter, statusFilter])

  useEffect(() => {
    void loadCalls()
  }, [loadCalls, refreshToken])

  return (
    <div className="space-y-5">
      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-4">
        <div className="relative min-w-[220px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by external Call ID, UUID, or Agent ID..."
            className="w-full rounded-lg border border-slate-700/80 bg-obsidian-950 py-2 pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/50 focus:outline-none"
          />
        </div>

        <select
          value={riskFilter}
          onChange={(e) => {
            setRiskFilter(e.target.value)
            setPage(1)
          }}
          className="rounded-lg border border-slate-700/80 bg-obsidian-950 px-3 py-2 text-xs text-slate-200"
        >
          <option value="">All Risk Categories</option>
          <option value="LOW">LOW (0–19)</option>
          <option value="MEDIUM">MEDIUM (20–39)</option>
          <option value="HIGH">HIGH (40–69)</option>
          <option value="CRITICAL">CRITICAL (70–100)</option>
        </select>

        <select
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value)
            setPage(1)
          }}
          className="rounded-lg border border-slate-700/80 bg-obsidian-950 px-3 py-2 text-xs text-slate-200"
        >
          <option value="">All Processing Statuses</option>
          <option value="PASS">PASS</option>
          <option value="FAIL">FAIL</option>
          <option value="INDETERMINATE">INDETERMINATE</option>
        </select>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void loadCalls()} />}
      {loading && <LoadingState label="Querying audited calls..." />}

      {!loading && !error && calls.length === 0 && (
        <EmptyState
          title="No Matching Calls Found"
          description="Try clearing search filters or ingest new calls via POST /api/v1/calls/ingest."
        />
      )}

      {!loading && !error && calls.length > 0 && (
        <div className="overflow-hidden rounded-xl border border-slate-800/80 bg-obsidian-900/70">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-obsidian-950/60 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Call ID</th>
                  <th className="px-4 py-3">Agent</th>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Risk Category</th>
                  <th className="px-4 py-3">Processing Status</th>
                  <th className="px-4 py-3 text-right">Violations</th>
                  <th className="px-4 py-3 text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {calls.map((c) => (
                  <tr
                    key={c.call_id}
                    onClick={() => onInspectCall(c.call_id)}
                    className="cursor-pointer transition hover:bg-slate-800/40"
                  >
                    <td className="px-4 py-3">
                      <div className="font-mono font-semibold text-cyan-300">
                        {c.external_call_id}
                      </div>
                      <div className="font-mono text-[10px] text-slate-500">
                        {c.call_id.slice(0, 12)}… · v{c.latest_policy_version ?? '—'}
                      </div>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">{c.agent_id}</td>
                    <td className="px-4 py-3 font-mono text-[11px] text-slate-400">
                      {formatUtc(c.ingested_at)}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <RiskBadge category={c.risk_category} />
                        {c.risk_score !== null && (
                          <span className="font-mono text-[11px] text-slate-400">
                            {c.risk_score.toFixed(1)}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <StatusBadge status={c.overall_status} />
                        <span className="font-mono text-[10px] text-slate-500">
                          {c.completeness_status}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right font-mono font-semibold text-slate-200">
                      {c.violation_count}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <button
                        onClick={(e) => {
                          e.stopPropagation()
                          onInspectCall(c.call_id)
                        }}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-obsidian-950 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:border-cyan-500/40 hover:text-cyan-300"
                      >
                        <Eye className="h-3 w-3" />
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="flex items-center justify-between border-t border-slate-800 bg-obsidian-950/60 px-4 py-3 text-xs text-slate-400">
            <span>
              Page <strong className="text-slate-200">{page}</strong> · Total{' '}
              <strong className="text-slate-200">{total}</strong> call(s)
            </span>
            <div className="flex items-center gap-2">
              <button
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2.5 py-1 text-slate-300 hover:bg-slate-800 disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" /> Prev
              </button>
              <button
                disabled={!hasNext}
                onClick={() => setPage((p) => p + 1)}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2.5 py-1 text-slate-300 hover:bg-slate-800 disabled:opacity-40"
              >
                Next <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

