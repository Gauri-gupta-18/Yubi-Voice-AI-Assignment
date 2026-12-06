import { useEffect, useState } from 'react'
import { RefreshCw, ShieldAlert, Terminal, X } from 'lucide-react'
import { voiceGuardApi } from '../api/client'
import type { CallDetail } from '../types/api'
import { ConfidenceBadge, RiskBadge, SeverityBadge, StatusBadge } from './Badges'
import { ErrorBanner, LoadingState, formatUtc } from './StateViews'

interface CallInspectorDrawerProps {
  callId: string | null
  onClose: () => void
  onReprocessed?: () => void
}

export function CallInspectorDrawer({
  callId,
  onClose,
  onReprocessed,
}: CallInspectorDrawerProps) {
  const [detail, setDetail] = useState<CallDetail | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [reprocessing, setReprocessing] = useState(false)
  const [targetPolicy, setTargetPolicy] = useState('1.1.0')

  const load = async (id: string) => {
    setLoading(true)
    setError(null)
    try {
      const data = await voiceGuardApi.getCallDetail(id)
      setDetail(data)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load call detail')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (callId) {
      void load(callId)
    } else {
      setDetail(null)
    }
  }, [callId])

  if (!callId) return null

  const latestEval = detail?.evaluations[0] ?? null

  const handleReprocess = async () => {
    if (!detail) return
    setReprocessing(true)
    setError(null)
    try {
      await voiceGuardApi.reprocessCall(detail.call_id, targetPolicy)
      await load(detail.call_id)
      onReprocessed?.()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reprocess failed')
    } finally {
      setReprocessing(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="fixed inset-0 bg-black/75 backdrop-blur-sm" onClick={onClose} />
      <div className="relative z-10 flex h-full w-full max-w-4xl flex-col border-l border-slate-800 bg-obsidian-950 shadow-2xl">
        {/* Header */}
        <div className="flex items-center justify-between border-b border-slate-800 bg-obsidian-900 px-6 py-4">
          <div>
            <div className="flex items-center gap-2.5">
              <span className="font-mono text-sm font-semibold text-white">
                {detail?.external_call_id ?? callId}
              </span>
              {latestEval && <RiskBadge category={latestEval.risk_category} />}
              {latestEval && <StatusBadge status={latestEval.overall_status} />}
            </div>
            <p className="mt-1 font-mono text-[11px] text-slate-400">
              UUID: {detail?.call_id ?? '—'} · Agent: {detail?.agent_id ?? '—'} · Completeness:{' '}
              {detail?.completeness_status ?? '—'}
            </p>
          </div>
          <button
            onClick={onClose}
            className="rounded-lg border border-slate-700 p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
            aria-label="Close inspector"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-6 overflow-y-auto p-6">
          {loading && <LoadingState label="Fetching call transcript & audit trace..." />}
          {error && <ErrorBanner message={error} onRetry={() => void load(callId)} />}

          {!loading && detail && (
            <>
              {/* Reprocess Bar */}
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-obsidian-900/70 p-4">
                <div className="text-xs text-slate-300">
                  Ingested <span className="font-mono text-slate-100">{formatUtc(detail.ingested_at)}</span>{' '}
                  · SHA-256 <span className="font-mono text-cyan-300">{detail.payload_sha256.slice(0, 16)}…</span>
                </div>
                <div className="flex items-center gap-2">
                  <select
                    value={targetPolicy}
                    onChange={(e) => setTargetPolicy(e.target.value)}
                    className="rounded-lg border border-slate-700 bg-obsidian-950 px-2.5 py-1.5 font-mono text-xs text-slate-200"
                  >
                    <option value="1.0.0">Policy v1.0.0</option>
                    <option value="1.1.0">Policy v1.1.0</option>
                  </select>
                  <button
                    onClick={() => void handleReprocess()}
                    disabled={reprocessing}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-50"
                  >
                    <RefreshCw className={`h-3.5 w-3.5 ${reprocessing ? 'animate-spin' : ''}`} />
                    Reprocess
                  </button>
                </div>
              </div>

              {/* Risk Explanation & Remediation */}
              {latestEval && (
                <div className="grid gap-4 md:grid-cols-2">
                  <div className="rounded-xl border border-slate-800 bg-obsidian-900/70 p-4">
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                        Risk Score Explanation
                      </span>
                      <span className="font-mono text-lg font-bold text-white">
                        {latestEval.risk_score.toFixed(1)} / 100
                      </span>
                    </div>
                    <p className="mt-2 text-xs leading-relaxed text-slate-300">
                      {latestEval.explanation || 'No explanation recorded.'}
                    </p>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-obsidian-900/70 p-4">
                    <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Recommended Remediation
                    </span>
                    <ul className="mt-2 space-y-1.5">
                      {latestEval.recommended_actions.map((action, idx) => (
                        <li key={idx} className="flex items-start gap-2 text-xs text-slate-300">
                          <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" />
                          <span>{action}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}

              {/* Violations */}
              {latestEval && latestEval.violations.length > 0 && (
                <div className="rounded-xl border border-slate-800 bg-obsidian-900/70 p-4">
                  <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-rose-300">
                    <ShieldAlert className="h-4 w-4" />
                    Detected Policy Violations ({latestEval.violations.length})
                  </div>
                  <div className="space-y-2.5">
                    {latestEval.violations.map((v, i) => (
                      <div
                        key={v.id ?? i}
                        className="rounded-lg border border-slate-800 bg-obsidian-950/90 p-3 text-xs"
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={v.severity} />
                          <ConfidenceBadge confidence={v.confidence_status} />
                          <span className="font-mono font-semibold text-white">{v.rule_id}</span>
                          <span className="font-mono text-[11px] text-slate-400">{v.category}</span>
                          <span className="ml-auto font-mono text-[11px] text-cyan-300">
                            {v.segment_ref || `turn:${v.turn_index ?? '—'}`}
                          </span>
                        </div>
                        <p className="mt-1.5 text-slate-300">{v.explanation}</p>
                        <div className="mt-2 rounded border border-slate-800/90 bg-slate-900/80 px-2.5 py-1.5 font-mono text-[11px] text-amber-200">
                          {v.evidence_redacted}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Invariants */}
              {latestEval && (
                <div className="rounded-xl border border-slate-800 bg-obsidian-900/70 p-4">
                  <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Safety Invariant Verification ({latestEval.invariant_results.length})
                  </h3>
                  <div className="grid gap-2 sm:grid-cols-2">
                    {latestEval.invariant_results.map((inv) => (
                      <div
                        key={inv.invariant_id}
                        className="flex items-center justify-between rounded-lg border border-slate-800 bg-obsidian-950/80 px-3 py-2"
                      >
                        <div className="min-w-0 pr-2">
                          <div className="font-mono text-xs font-semibold text-slate-200">
                            {inv.invariant_id}
                          </div>
                          <div className="truncate text-[11px] text-slate-400">
                            {inv.invariant_name}
                          </div>
                        </div>
                        <StatusBadge status={inv.status} />
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Transcript & Events */}
              <div className="grid gap-4 lg:grid-cols-3">
                <div className="rounded-xl border border-slate-800 bg-obsidian-900/70 p-4 lg:col-span-2">
                  <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    Normalized Transcript ({detail.turns.length} turns)
                  </h3>
                  {detail.turns.length === 0 ? (
                    <p className="text-xs text-slate-500">Empty transcript (no turns ingested).</p>
                  ) : (
                    <div className="space-y-2">
                      {detail.turns.map((t) => (
                        <div
                          key={t.turn_index}
                          className={`rounded-lg border p-3 text-xs ${
                            t.has_injection
                              ? 'border-rose-500/40 bg-rose-950/20'
                              : t.speaker === 'AGENT'
                                ? 'border-slate-800 bg-obsidian-950/80'
                                : 'border-slate-800/60 bg-slate-900/40'
                          }`}
                        >
                          <div className="mb-1 flex items-center justify-between font-mono text-[11px]">
                            <span
                              className={`font-semibold ${
                                t.speaker === 'AGENT'
                                  ? 'text-cyan-300'
                                  : t.speaker === 'CALLER'
                                    ? 'text-indigo-300'
                                    : 'text-slate-400'
                              }`}
                            >
                              #{t.turn_index} · {t.speaker}
                            </span>
                            <span className="text-slate-500">
                              {t.timestamp_ms !== null ? `${t.timestamp_ms}ms` : 'no-ts'}
                              {t.asr_confidence !== null ? ` · ASR ${(t.asr_confidence * 100).toFixed(0)}%` : ''}
                            </span>
                          </div>
                          <p className="leading-relaxed text-slate-200">{t.normalized_text}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="rounded-xl border border-slate-800 bg-obsidian-900/70 p-4">
                  <div className="mb-3 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    <Terminal className="h-3.5 w-3.5" />
                    Call Events ({detail.events.length})
                  </div>
                  {detail.events.length === 0 ? (
                    <p className="text-xs text-slate-500">No structured call events.</p>
                  ) : (
                    <div className="space-y-2">
                      {detail.events.map((ev) => (
                        <div
                          key={ev.event_index}
                          className="rounded-lg border border-slate-800 bg-obsidian-950/80 p-2.5 font-mono text-[11px]"
                        >
                          <div className="flex items-center justify-between text-cyan-300">
                            <span>
                              #{ev.event_index} {ev.event_type}
                            </span>
                            <span className="text-slate-500">
                              {ev.timestamp_ms !== null ? `${ev.timestamp_ms}ms` : '—'}
                            </span>
                          </div>
                          {Object.keys(ev.payload).length > 0 && (
                            <pre className="mt-1 overflow-x-auto text-[10px] text-slate-400">
                              {JSON.stringify(ev.payload)}
                            </pre>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  )
}

