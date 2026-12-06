import { useCallback, useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, Lock, ShieldCheck } from 'lucide-react'
import { voiceGuardApi } from '../api/client'
import type { AuditRecord, CallDetail } from '../types/api'
import { RiskBadge, SeverityBadge, StatusBadge } from '../components/Badges'
import { EmptyState, ErrorBanner, LoadingState, formatUtc } from '../components/StateViews'

interface AuditDetailsPageProps {
  refreshToken: number
}

export function AuditDetailsPage({ refreshToken }: AuditDetailsPageProps) {
  const [audits, setAudits] = useState<AuditRecord[]>([])
  const [total, setTotal] = useState(0)
  const [hasNext, setHasNext] = useState(false)
  const [page, setPage] = useState(1)
  const [eventFilter, setEventFilter] = useState('')
  const [chainValid, setChainValid] = useState<boolean | null>(null)

  const [selectedCallDetail, setSelectedCallDetail] = useState<CallDetail | null>(null)
  const [selectedAudit, setSelectedAudit] = useState<AuditRecord | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadAudits = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [audRes, sysRes] = await Promise.all([
        voiceGuardApi.listAudits({ page, page_size: 12, event_type: eventFilter }),
        voiceGuardApi.getSystemStatus(),
      ])
      setAudits(audRes.items)
      setTotal(audRes.total)
      setHasNext(audRes.has_next)
      setChainValid(sysRes.audit_chain_valid)

      const firstWithCall = audRes.items.find((a) => a.call_id)
      if (firstWithCall && !selectedAudit) {
        void selectAuditRow(firstWithCall)
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load audit records')
    } finally {
      setLoading(false)
    }
  }, [page, eventFilter])

  useEffect(() => {
    void loadAudits()
  }, [loadAudits, refreshToken])

  const selectAuditRow = async (record: AuditRecord) => {
    setSelectedAudit(record)
    if (!record.call_id) {
      setSelectedCallDetail(null)
      return
    }
    setDetailLoading(true)
    try {
      const detail = await voiceGuardApi.getCallDetail(record.call_id)
      setSelectedCallDetail(detail)
    } catch {
      setSelectedCallDetail(null)
    } finally {
      setDetailLoading(false)
    }
  }

  const activeEval =
    selectedCallDetail?.evaluations.find(
      (ev) => ev.evaluation_id === selectedAudit?.evaluation_id,
    ) ??
    selectedCallDetail?.evaluations[0] ??
    null

  return (
    <div className="space-y-5">
      {/* Header Integrity Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-4">
        <div className="flex items-center gap-2.5 text-xs">
          <Lock className="h-4 w-4 text-cyan-400" />
          <span className="font-semibold text-slate-200">Immutable Hash-Chained Audit Log</span>
          {chainValid !== null && (
            <span
              className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                chainValid
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'
                  : 'border-rose-500/40 bg-rose-500/15 text-rose-400'
              }`}
            >
              <ShieldCheck className="h-3 w-3" />
              {chainValid ? 'CHAIN VERIFIED' : 'CHAIN MISMATCH'}
            </span>
          )}
        </div>

        <select
          value={eventFilter}
          onChange={(e) => {
            setEventFilter(e.target.value)
            setPage(1)
          }}
          className="rounded-lg border border-slate-700/80 bg-obsidian-950 px-3 py-1.5 text-xs text-slate-200"
        >
          <option value="">All Audit Events</option>
          <option value="CALL_AUDITED">CALL_AUDITED</option>
          <option value="QUARANTINED">QUARANTINED</option>
        </select>
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void loadAudits()} />}
      {loading && <LoadingState label="Loading immutable audit trail..." />}

      {!loading && !error && audits.length === 0 && (
        <EmptyState
          title="Audit Trail Is Empty"
          description="Ingest calls to generate cryptographically linked audit records."
        />
      )}

      {!loading && !error && audits.length > 0 && (
        <div className="grid gap-6 xl:grid-cols-5">
          {/* Left: Complete Audit Trail Table */}
          <div className="overflow-hidden rounded-xl border border-slate-800/80 bg-obsidian-900/70 xl:col-span-2">
            <div className="border-b border-slate-800 px-4 py-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Audit Log Stream ({total})
            </div>
            <div className="divide-y divide-slate-800/70">
              {audits.map((a) => {
                const isSelected = selectedAudit?.id === a.id
                return (
                  <button
                    key={a.id}
                    onClick={() => void selectAuditRow(a)}
                    className={`w-full px-4 py-3 text-left transition ${
                      isSelected ? 'bg-cyan-500/10' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono font-semibold text-cyan-300">
                        #{a.seq_no} · {a.event_type}
                      </span>
                      <span className="font-mono text-[10px] text-slate-400">
                        {formatUtc(a.created_at)}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between font-mono text-[11px] text-slate-400">
                      <span className="truncate">
                        {String(a.details.external_call_id ?? a.call_id ?? 'quarantine')}
                      </span>
                      <span className="text-slate-500">{a.entry_hash.slice(0, 10)}…</span>
                    </div>
                  </button>
                )
              })}
            </div>

            <div className="flex items-center justify-between border-t border-slate-800 bg-obsidian-950/60 px-4 py-2.5 text-xs text-slate-400">
              <span>Page {page}</span>
              <div className="flex gap-1.5">
                <button
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="rounded border border-slate-700 px-2 py-1 hover:bg-slate-800 disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </button>
                <button
                  disabled={!hasNext}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded border border-slate-700 px-2 py-1 hover:bg-slate-800 disabled:opacity-40"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>

          {/* Right: Forensic Audit Detail */}
          <div className="space-y-4 xl:col-span-3">
            {detailLoading && <LoadingState label="Loading evaluation & invariant trace..." />}

            {!detailLoading && selectedAudit && (
              <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                  <div>
                    <div className="font-mono text-xs font-semibold text-white">
                      Audit Entry #{selectedAudit.seq_no} · {selectedAudit.event_type}
                    </div>
                    <div className="mt-0.5 font-mono text-[11px] text-slate-400">
                      Actor: {selectedAudit.actor} · Recorded {formatUtc(selectedAudit.created_at)}
                    </div>
                  </div>
                  {activeEval && (
                    <div className="flex items-center gap-2">
                      <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                        Policy v{activeEval.policy_version}
                      </span>
                      <RiskBadge category={activeEval.risk_category} />
                      <StatusBadge status={activeEval.overall_status} />
                    </div>
                  )}
                </div>

                {/* Cryptographic Hash Linkage */}
                <div className="mt-3 grid gap-2 font-mono text-[11px] sm:grid-cols-2">
                  <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-2.5">
                    <span className="text-slate-500">prev_hash</span>
                    <div className="mt-0.5 truncate text-slate-300">{selectedAudit.prev_hash}</div>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-2.5">
                    <span className="text-slate-500">entry_hash</span>
                    <div className="mt-0.5 truncate text-emerald-300">{selectedAudit.entry_hash}</div>
                  </div>
                </div>
              </div>
            )}

            {!detailLoading && activeEval && (
              <>
                {/* Risk Score Explanation */}
                <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Risk Score Explanation
                    </h3>
                    <span className="font-mono text-base font-bold text-white">
                      {activeEval.risk_score.toFixed(2)} / 100
                    </span>
                  </div>
                  <p className="mt-2 text-xs leading-relaxed text-slate-200">
                    {activeEval.explanation || 'No explanation provided.'}
                  </p>
                  <pre className="mt-3 overflow-x-auto rounded-lg border border-slate-800 bg-obsidian-950 p-3 font-mono text-[11px] text-slate-300">
                    {JSON.stringify(activeEval.score_breakdown, null, 2)}
                  </pre>
                </div>

                {/* Invariant Verification Results */}
                <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
                  <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Invariant Verification Results
                  </h3>
                  <div className="space-y-2">
                    {activeEval.invariant_results.map((inv) => (
                      <div
                        key={inv.invariant_id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-obsidian-950/90 px-3 py-2.5 text-xs"
                      >
                        <div>
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-semibold text-white">
                              {inv.invariant_id}
                            </span>
                            <SeverityBadge severity={inv.severity} />
                            <span className="text-slate-300">{inv.invariant_name}</span>
                          </div>
                          {Boolean(inv.details?.reason) && (
                            <p className="mt-1 text-[11px] text-slate-400">
                              {String(inv.details.reason)}
                            </p>
                          )}
                        </div>
                        <StatusBadge status={inv.status} />
                      </div>
                    ))}
                  </div>
                </div>

                {/* Processing History across Policy Versions */}
                {selectedCallDetail && (
                  <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
                    <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Processing History ({selectedCallDetail.evaluations.length} Evaluation(s))
                    </h3>
                    <div className="space-y-2">
                      {selectedCallDetail.evaluations.map((ev) => (
                        <div
                          key={ev.evaluation_id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-obsidian-950 px-3 py-2 text-xs"
                        >
                          <div className="flex items-center gap-2 font-mono">
                            <span className="text-cyan-300">v{ev.policy_version}</span>
                            <span className="text-slate-500">·</span>
                            <span className="text-slate-300">{ev.evaluation_id.slice(0, 12)}…</span>
                          </div>
                          <div className="flex items-center gap-3">
                            <RiskBadge category={ev.risk_category} />
                            <span className="font-mono text-slate-200">{ev.risk_score.toFixed(1)}</span>
                            <StatusBadge status={ev.overall_status} />
                            <span className="font-mono text-[11px] text-slate-400">
                              {formatUtc(ev.evaluated_at)}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )}

            {!detailLoading && selectedAudit && !activeEval && (
              <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                  Quarantine / Audit Event Payload
                </h3>
                <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-obsidian-950 p-3 font-mono text-xs text-slate-300">
                  {JSON.stringify(selectedAudit.details, null, 2)}
                </pre>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

