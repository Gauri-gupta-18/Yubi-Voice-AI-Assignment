import { useCallback, useEffect, useState } from 'react'
import { ChevronLeft, ChevronRight, ExternalLink, Filter } from 'lucide-react'
import { voiceGuardApi } from '../api/client'
import type { ViolationListing } from '../types/api'
import { ConfidenceBadge, SeverityBadge } from '../components/Badges'
import { EmptyState, ErrorBanner, LoadingState, formatUtc } from '../components/StateViews'

interface ViolationCenterPageProps {
  refreshToken: number
  onInspectCall: (callId: string) => void
}

export function ViolationCenterPage({ refreshToken, onInspectCall }: ViolationCenterPageProps) {
  const [items, setItems] = useState<ViolationListing[]>([])
  const [total, setTotal] = useState(0)
  const [hasNext, setHasNext] = useState(false)
  const [page, setPage] = useState(1)
  const pageSize = 15

  const [severity, setSeverity] = useState('')
  const [policyVersion, setPolicyVersion] = useState('')
  const [ruleSearch, setRuleSearch] = useState('')
  const [category, setCategory] = useState('')

  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await voiceGuardApi.listViolations({
        page,
        page_size: pageSize,
        severity,
        policy_version: policyVersion,
        rule_id: ruleSearch,
        category,
      })
      setItems(res.items)
      setTotal(res.total)
      setHasNext(res.has_next)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load violations')
    } finally {
      setLoading(false)
    }
  }, [page, severity, policyVersion, ruleSearch, category])

  useEffect(() => {
    void load()
  }, [load, refreshToken])

  return (
    <div className="space-y-5">
      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-4">
        <div className="flex items-center gap-2 text-xs font-medium text-slate-400">
          <Filter className="h-4 w-4 text-cyan-400" />
          Filters:
        </div>

        <select
          value={severity}
          onChange={(e) => {
            setSeverity(e.target.value)
            setPage(1)
          }}
          className="rounded-lg border border-slate-700/80 bg-obsidian-950 px-3 py-2 text-xs text-slate-200"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>

        <select
          value={policyVersion}
          onChange={(e) => {
            setPolicyVersion(e.target.value)
            setPage(1)
          }}
          className="rounded-lg border border-slate-700/80 bg-obsidian-950 px-3 py-2 text-xs text-slate-200"
        >
          <option value="">All Policy Versions</option>
          <option value="1.0.0">Policy v1.0.0</option>
          <option value="1.1.0">Policy v1.1.0</option>
        </select>

        <select
          value={category}
          onChange={(e) => {
            setCategory(e.target.value)
            setPage(1)
          }}
          className="rounded-lg border border-slate-700/80 bg-obsidian-950 px-3 py-2 text-xs text-slate-200"
        >
          <option value="">All Categories</option>
          <option value="PII_PCI">PII / PCI Exposure</option>
          <option value="MISSING_CONSENT">Missing Consent</option>
          <option value="UNAUTHORIZED_COLLECTION">Unauthorized Collection</option>
          <option value="UNAUTHORIZED_COMMITMENT">False Promises / Commitments</option>
          <option value="UNAUTHORIZED_ADVICE">Unauthorized Advice</option>
          <option value="TOXICITY">Abusive / Discriminatory</option>
          <option value="DISCLOSURE">Missing Disclosure</option>
          <option value="ESCALATION_FAILURE">Escalation Failure</option>
          <option value="ADVERSARIAL">Prompt Injection</option>
          <option value="UNSAFE_RESPONSE">Unsafe Response</option>
        </select>

        <input
          type="text"
          value={ruleSearch}
          onChange={(e) => {
            setRuleSearch(e.target.value)
            setPage(1)
          }}
          placeholder="Filter by Rule ID (e.g. PII-PAN)..."
          className="min-w-[190px] flex-1 rounded-lg border border-slate-700/80 bg-obsidian-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/50 focus:outline-none"
        />
      </div>

      {error && <ErrorBanner message={error} onRetry={() => void load()} />}
      {loading && <LoadingState label="Querying policy violations..." />}

      {!loading && !error && items.length === 0 && (
        <EmptyState
          title="No Violations Match Your Filters"
          description="Adjust severity, policy version, or category filters to inspect other findings."
        />
      )}

      {!loading && !error && items.length > 0 && (
        <div className="space-y-3">
          {items.map((v) => (
            <div
              key={v.id}
              className="rounded-xl border border-slate-800/80 bg-obsidian-900/75 p-4 transition hover:border-slate-700"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={v.severity} />
                  <ConfidenceBadge confidence={v.confidence_status} />
                  <span className="font-mono text-xs font-semibold text-white">{v.rule_id}</span>
                  <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
                    {v.category}
                  </span>
                  <span className="font-mono text-[11px] text-cyan-300">
                    {v.policy_id || 'POL'} v{v.policy_version}
                  </span>
                </div>

                <div className="flex items-center gap-3 text-xs">
                  <span className="font-mono text-[11px] text-slate-400">
                    {formatUtc(v.evaluated_at)}
                  </span>
                  <button
                    onClick={() => onInspectCall(v.call_id)}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-obsidian-950 px-2.5 py-1 font-mono text-[11px] text-cyan-300 hover:border-cyan-500/40"
                  >
                    {v.external_call_id}
                    <ExternalLink className="h-3 w-3" />
                  </button>
                </div>
              </div>

              <p className="mt-2 text-xs text-slate-300">{v.explanation}</p>

              <div className="mt-3 grid gap-3 md:grid-cols-2">
                <div>
                  <div className="mb-1 flex items-center justify-between text-[11px] text-slate-400">
                    <span>Redacted Evidence Snippet</span>
                    <span className="font-mono text-slate-500">
                      {v.segment_ref || `turn:${v.turn_index ?? '—'}`}
                    </span>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-2.5 font-mono text-[11px] text-amber-200">
                    {v.evidence_redacted}
                  </div>
                </div>

                <div>
                  <div className="mb-1 flex items-center justify-between text-[11px] text-slate-400">
                    <span>Detection Method & Recommended Remediation</span>
                    <span className="font-mono text-cyan-400">{v.detection_method}</span>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-2.5 text-[11px] text-slate-300">
                    {v.recommended_actions.length > 0 ? (
                      <ul className="space-y-1">
                        {v.recommended_actions.slice(0, 2).map((act, i) => (
                          <li key={i} className="flex items-start gap-1.5">
                            <span className="mt-1 h-1 w-1 shrink-0 rounded-full bg-emerald-400" />
                            <span>{act}</span>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <span className="text-slate-500">Review policy rule and agent guardrail.</span>
                    )}
                  </div>
                </div>
              </div>
            </div>
          ))}

          {/* Pagination */}
          <div className="flex items-center justify-between rounded-xl border border-slate-800/80 bg-obsidian-900/70 px-4 py-3 text-xs text-slate-400">
            <span>
              Page <strong className="text-slate-200">{page}</strong> · Total{' '}
              <strong className="text-slate-200">{total}</strong> violation(s)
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

