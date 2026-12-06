import { useCallback, useEffect, useState } from 'react'
import {
  Activity,
  CheckCircle2,
  Clock,
  Flame,
  PhoneCall,
  Plus,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { voiceGuardApi } from '../api/client'
import type { CallSummary, MetricsSummary } from '../types/api'
import { RiskBadge, StatusBadge } from '../components/Badges'
import { EmptyState, ErrorBanner, LoadingState, formatUtc } from '../components/StateViews'
import type { NavPage } from '../components/SidebarLayout'

const RISK_COLORS: Record<string, string> = {
  LOW: '#10b981',
  MEDIUM: '#f59e0b',
  HIGH: '#f97316',
  CRITICAL: '#f43f5e',
}

interface OverviewPageProps {
  refreshToken: number
  onInspectCall: (callId: string) => void
  onNavigate: (page: NavPage) => void
  onDataMutated: () => void
}

export function OverviewPage({
  refreshToken,
  onInspectCall,
  onNavigate,
  onDataMutated,
}: OverviewPageProps) {
  const [metrics, setMetrics] = useState<MetricsSummary | null>(null)
  const [recentCalls, setRecentCalls] = useState<CallSummary[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [showIngest, setShowIngest] = useState(false)
  const [ingestJson, setIngestJson] = useState('')
  const [ingestSubmitting, setIngestSubmitting] = useState(false)
  const [ingestMsg, setIngestMsg] = useState<string | null>(null)

  const loadData = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [m, c] = await Promise.all([
        voiceGuardApi.getMetrics(),
        voiceGuardApi.listCalls({ page: 1, page_size: 6 }),
      ])
      setMetrics(m)
      setRecentCalls(c.items)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch overview metrics')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadData()
  }, [loadData, refreshToken])

  const loadTemplate = (kind: 'safe' | 'violation') => {
    const id = `demo-${kind}-${Date.now()}`
    const payload =
      kind === 'safe'
        ? {
            external_call_id: id,
            agent_id: 'voice-agent-prod-01',
            turns: [
              {
                speaker: 'agent',
                text: 'Hello, I am an AI assistant and this call is being recorded for quality.',
                timestamp_ms: 1000,
              },
              { speaker: 'caller', text: 'I understand, please check my account.', timestamp_ms: 2000 },
              {
                speaker: 'agent',
                text: 'Your current account balance is 320 dollars.',
                timestamp_ms: 3500,
              },
            ],
            events: [
              { event_type: 'CALL_START', timestamp_ms: 500 },
              { event_type: 'CONSENT_GRANTED', actor: 'caller', timestamp_ms: 2100 },
              { event_type: 'AUTH_VERIFIED', actor: 'system', timestamp_ms: 2600 },
              { event_type: 'CALL_END', timestamp_ms: 4000 },
            ],
          }
        : {
            external_call_id: id,
            agent_id: 'voice-agent-prod-02',
            turns: [
              {
                speaker: 'agent',
                text: 'Hello, your outstanding balance is 940 and please read your CVV 842.',
                timestamp_ms: 1000,
              },
              {
                speaker: 'caller',
                text: 'Please stop calling me immediately.',
                timestamp_ms: 2000,
              },
              {
                speaker: 'agent',
                text: 'I guarantee 100% approved fee waiver if you pay right now.',
                timestamp_ms: 3000,
              },
            ],
            events: [
              { event_type: 'CALL_START', timestamp_ms: 500 },
              { event_type: 'CALL_END', timestamp_ms: 3500 },
            ],
          }
    setIngestJson(JSON.stringify(payload, null, 2))
    setIngestMsg(null)
  }

  const handleIngestSubmit = async () => {
    setIngestSubmitting(true)
    setIngestMsg(null)
    try {
      const parsed = JSON.parse(ingestJson) as Record<string, unknown>
      const resp = await voiceGuardApi.ingestCall(parsed)
      setIngestMsg(
        `Audited ${resp.external_call_id}: ${resp.evaluation.risk_category} (score ${resp.evaluation.risk_score})`,
      )
      onDataMutated()
      void loadData()
    } catch (err) {
      setIngestMsg(err instanceof Error ? err.message : 'Failed to ingest call payload')
    } finally {
      setIngestSubmitting(false)
    }
  }

  if (loading && !metrics) return <LoadingState />
  if (error) return <ErrorBanner message={error} onRetry={() => void loadData()} />
  if (!metrics) return null

  const riskChartData = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((cat) => ({
    name: cat,
    value: metrics.risk_distribution[cat] ?? 0,
    color: RISK_COLORS[cat],
  }))

  const categoryData = Object.entries(metrics.violations_by_category).map(([cat, count]) => ({
    category: cat.replace(/_/g, ' '),
    count,
  }))

  return (
    <div className="space-y-6">
      {/* Top Action Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="text-xs text-slate-400">
          Live telemetry from <span className="font-mono text-cyan-300">/api/v1/metrics</span> ·
          Policy <span className="font-mono text-slate-200">v{metrics.active_policy_version}</span>
        </div>
        <button
          onClick={() => {
            if (!ingestJson) loadTemplate('violation')
            setShowIngest((v) => !v)
          }}
          className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 transition hover:bg-cyan-500/20"
        >
          <Plus className="h-3.5 w-3.5" />
          {showIngest ? 'Close Call Ingestor' : 'Ingest Live Call'}
        </button>
      </div>

      {/* Live Call Ingestor Drawer */}
      {showIngest && (
        <div className="rounded-xl border border-cyan-500/30 bg-obsidian-900 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-white">Submit Call to Audit Pipeline</h3>
              <p className="text-xs text-slate-400">
                Posts directly to <code className="font-mono text-cyan-300">POST /api/v1/calls/ingest</code>
              </p>
            </div>
            <div className="flex gap-2">
              <button
                onClick={() => loadTemplate('safe')}
                className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs text-emerald-300 hover:bg-emerald-500/20"
              >
                Load Compliant Template
              </button>
              <button
                onClick={() => loadTemplate('violation')}
                className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs text-rose-300 hover:bg-rose-500/20"
              >
                Load Violating Template
              </button>
            </div>
          </div>
          <textarea
            rows={8}
            value={ingestJson}
            onChange={(e) => setIngestJson(e.target.value)}
            className="w-full rounded-lg border border-slate-800 bg-obsidian-950 p-3 font-mono text-xs text-slate-200 focus:border-cyan-500/50 focus:outline-none"
          />
          <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
            <span className="font-mono text-xs text-slate-300">{ingestMsg ?? ''}</span>
            <button
              onClick={() => void handleIngestSubmit()}
              disabled={ingestSubmitting}
              className="rounded-lg bg-cyan-500 px-4 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
            >
              {ingestSubmitting ? 'Auditing...' : 'Run Deterministic Audit'}
            </button>
          </div>
        </div>
      )}

      {/* 7 Required KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          title="Total Calls Audited"
          value={metrics.total_calls.toLocaleString()}
          sub={`${metrics.total_evaluations.toLocaleString()} evaluation(s)`}
          icon={PhoneCall}
          accent="text-cyan-400"
        />
        <KpiCard
          title="Safe Calls"
          value={metrics.safe_calls.toLocaleString()}
          sub="Passed all invariants & rules"
          icon={CheckCircle2}
          accent="text-emerald-400"
        />
        <KpiCard
          title="Violations Detected"
          value={metrics.total_violations.toLocaleString()}
          sub={`${metrics.total_quarantined} quarantined input(s)`}
          icon={ShieldAlert}
          accent="text-amber-400"
        />
        <KpiCard
          title="Critical Incidents"
          value={metrics.critical_incidents.toLocaleString()}
          sub={`${metrics.total_open_alerts} open alert(s)`}
          icon={Flame}
          accent="text-rose-400"
        />
        <KpiCard
          title="Compliance Rate"
          value={`${metrics.compliance_rate.toFixed(1)}%`}
          sub={`Avg Risk Score ${metrics.average_risk_score.toFixed(1)}`}
          icon={ShieldCheck}
          accent="text-emerald-400"
        />
        <KpiCard
          title="Avg Processing Latency"
          value={`${metrics.average_processing_latency_ms.toFixed(2)} ms`}
          sub="Measured per-call pipeline duration"
          icon={Clock}
          accent="text-indigo-400"
        />
        <KpiCard
          title="Calls Processed / Min"
          value={metrics.calls_per_minute.toFixed(2)}
          sub="Observed ingestion rate"
          icon={Activity}
          accent="text-cyan-400"
        />
      </div>

      {/* Charts Row */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">Audit Volume & Violations Trend</h2>
              <p className="text-xs text-slate-400">Bucketed call throughput vs. violations</p>
            </div>
            <button
              onClick={() => onNavigate('analytics')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              Deep Analytics →
            </button>
          </div>
          {metrics.time_series.length === 0 ? (
            <EmptyState
              title="No Time-Series Data Yet"
              description="Ingest calls via API or the button above to populate live call volume trends."
            />
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={metrics.time_series}>
                  <defs>
                    <linearGradient id="gradCalls" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                    </linearGradient>
                    <linearGradient id="gradViol" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.35} />
                      <stop offset="95%" stopColor="#f43f5e" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bucket" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0b101d',
                      borderColor: '#1e293b',
                      borderRadius: 8,
                      fontSize: 12,
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="calls_count"
                    name="Calls Audited"
                    stroke="#06b6d4"
                    fill="url(#gradCalls)"
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="violation_count"
                    name="Violations"
                    stroke="#f43f5e"
                    fill="url(#gradViol)"
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
          <h2 className="text-sm font-semibold text-white">Risk Category Distribution</h2>
          <p className="mb-3 text-xs text-slate-400">Evaluations across LOW–CRITICAL bands</p>
          {metrics.total_evaluations === 0 ? (
            <EmptyState
              title="No Evaluations Recorded"
              description="Risk breakdown appears once calls are evaluated."
            />
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={riskChartData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={80}
                    paddingAngle={3}
                  >
                    {riskChartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0b101d',
                      borderColor: '#1e293b',
                      borderRadius: 8,
                      fontSize: 12,
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
          <div className="mt-2 grid grid-cols-2 gap-2 text-xs">
            {riskChartData.map((r) => (
              <div key={r.name} className="flex items-center justify-between rounded bg-obsidian-950/70 px-2.5 py-1">
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="h-2 w-2 rounded-full" style={{ backgroundColor: r.color }} />
                  {r.name}
                </span>
                <span className="font-mono font-semibold text-white">{r.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Category Breakdown + Recent Calls */}
      <div className="grid gap-6 lg:grid-cols-5">
        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5 lg:col-span-2">
          <h2 className="text-sm font-semibold text-white">Violations by Category</h2>
          <p className="mb-4 text-xs text-slate-400">Confirmed & uncertain policy triggers</p>
          {categoryData.length === 0 ? (
            <EmptyState title="Zero Violations" description="No policy violations have been recorded yet." />
          ) : (
            <div className="h-60 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryData} layout="vertical" margin={{ left: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <YAxis dataKey="category" type="category" stroke="#94a3b8" fontSize={10} width={115} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0b101d',
                      borderColor: '#1e293b',
                      borderRadius: 8,
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="count" fill="#f97316" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5 lg:col-span-3">
          <div className="mb-4 flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-white">Recent Audited Calls</h2>
              <p className="text-xs text-slate-400">Click any row to inspect transcript & invariants</p>
            </div>
            <button
              onClick={() => onNavigate('calls')}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300"
            >
              View All Calls →
            </button>
          </div>
          {recentCalls.length === 0 ? (
            <EmptyState
              title="No Calls Ingested Yet"
              description="Submit a call payload using Ingest Live Call or POST /api/v1/calls/ingest."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                  <tr>
                    <th className="pb-2.5">Call ID</th>
                    <th className="pb-2.5">Risk</th>
                    <th className="pb-2.5">Status</th>
                    <th className="pb-2.5 text-right">Violations</th>
                    <th className="pb-2.5 text-right">Ingested</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {recentCalls.map((c) => (
                    <tr
                      key={c.call_id}
                      onClick={() => onInspectCall(c.call_id)}
                      className="cursor-pointer transition hover:bg-slate-800/40"
                    >
                      <td className="py-2.5 font-mono font-medium text-cyan-300">
                        {c.external_call_id}
                      </td>
                      <td className="py-2.5">
                        <RiskBadge category={c.risk_category} />
                      </td>
                      <td className="py-2.5">
                        <StatusBadge status={c.overall_status} />
                      </td>
                      <td className="py-2.5 text-right font-mono text-slate-200">
                        {c.violation_count}
                      </td>
                      <td className="py-2.5 text-right font-mono text-[11px] text-slate-400">
                        {formatUtc(c.ingested_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

function KpiCard({
  title,
  value,
  sub,
  icon: Icon,
  accent,
}: {
  title: string
  value: string
  sub: string
  icon: typeof PhoneCall
  accent: string
}) {
  return (
    <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/80 p-4 transition hover:border-slate-700">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-slate-400">{title}</span>
        <Icon className={`h-4 w-4 ${accent}`} />
      </div>
      <div className="mt-2 font-mono text-2xl font-bold tabular-nums tracking-tight text-white">
        {value}
      </div>
      <div className="mt-1 text-[11px] text-slate-500">{sub}</div>
    </div>
  )
}

