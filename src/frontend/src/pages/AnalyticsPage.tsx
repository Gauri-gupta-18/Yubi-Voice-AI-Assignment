import { useCallback, useEffect, useState } from 'react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { voiceGuardApi } from '../api/client'
import type { MetricsSummary } from '../types/api'
import { SeverityBadge } from '../components/Badges'
import { EmptyState, ErrorBanner, LoadingState } from '../components/StateViews'
import type { Severity } from '../types/api'

const RISK_COLORS: Record<string, string> = {
  LOW: '#10b981',
  MEDIUM: '#f59e0b',
  HIGH: '#f97316',
  CRITICAL: '#f43f5e',
}

export function AnalyticsPage({ refreshToken }: { refreshToken: number }) {
  const [metrics, setMetrics] = useState<MetricsSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setMetrics(await voiceGuardApi.getMetrics())
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load analytics')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load, refreshToken])

  if (loading && !metrics) return <LoadingState label="Aggregating safety analytics..." />
  if (error) return <ErrorBanner message={error} onRetry={() => void load()} />
  if (!metrics) return null

  const riskDistData = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].map((cat) => ({
    category: cat,
    count: metrics.risk_distribution[cat] ?? 0,
    color: RISK_COLORS[cat],
  }))

  const violDistData = Object.entries(metrics.violations_by_category).map(([cat, count]) => ({
    category: cat.replace(/_/g, ' '),
    count,
  }))

  return (
    <div className="space-y-6">
      {/* Row 1: Calls Over Time + Processing Latency Trends */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
          <h2 className="text-sm font-semibold text-white">Calls Processed Over Time</h2>
          <p className="mb-4 text-xs text-slate-400">Total vs. safe vs. critical evaluations</p>
          {metrics.time_series.length === 0 ? (
            <EmptyState
              title="No Time-Series Observations"
              description="Ingest calls to observe bucketed call processing volume."
            />
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={metrics.time_series}>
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
                    name="Total Calls"
                    stroke="#06b6d4"
                    fill="#06b6d4"
                    fillOpacity={0.2}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="safe_count"
                    name="Safe Calls"
                    stroke="#10b981"
                    fill="#10b981"
                    fillOpacity={0.15}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="critical_count"
                    name="Critical"
                    stroke="#f43f5e"
                    fill="#f43f5e"
                    fillOpacity={0.2}
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
          <h2 className="text-sm font-semibold text-white">Processing Latency Trends (ms)</h2>
          <p className="mb-4 text-xs text-slate-400">
            Observed average per-call audit latency ({metrics.average_processing_latency_ms.toFixed(2)} ms overall)
          </p>
          {metrics.time_series.length === 0 ? (
            <EmptyState
              title="No Latency Measurements"
              description="Processing latency samples are recorded per audited call."
            />
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={metrics.time_series}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="bucket" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} unit="ms" />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0b101d',
                      borderColor: '#1e293b',
                      borderRadius: 8,
                      fontSize: 12,
                    }}
                  />
                  <Line
                    type="monotone"
                    dataKey="avg_latency_ms"
                    name="Avg Latency (ms)"
                    stroke="#818cf8"
                    strokeWidth={2.5}
                    dot={{ r: 3, fill: '#818cf8' }}
                  />
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </div>

      {/* Row 2: Violation Distribution + Risk Category Distribution */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
          <h2 className="text-sm font-semibold text-white">Violation Distribution</h2>
          <p className="mb-4 text-xs text-slate-400">Findings grouped by policy violation category</p>
          {violDistData.length === 0 ? (
            <EmptyState title="No Violations" description="Zero policy violations detected so far." />
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={violDistData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="category" stroke="#64748b" fontSize={10} />
                  <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0b101d',
                      borderColor: '#1e293b',
                      borderRadius: 8,
                      fontSize: 12,
                    }}
                  />
                  <Bar dataKey="count" name="Violations" fill="#f97316" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
          <h2 className="text-sm font-semibold text-white">Risk Category Distribution</h2>
          <p className="mb-4 text-xs text-slate-400">Evaluations across LOW, MEDIUM, HIGH, CRITICAL</p>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskDistData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="category" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0b101d',
                    borderColor: '#1e293b',
                    borderRadius: 8,
                    fontSize: 12,
                  }}
                />
                <Bar dataKey="count" name="Evaluations" radius={[4, 4, 0, 0]}>
                  {riskDistData.map((entry) => (
                    <Cell key={entry.category} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Row 3: Frequently Violated Policies */}
      <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
        <h2 className="text-sm font-semibold text-white">Frequently Violated Policies & Rules</h2>
        <p className="mb-4 text-xs text-slate-400">Top triggered rule IDs ranked by occurrence count</p>
        {metrics.top_violated_rules.length === 0 ? (
          <EmptyState
            title="No Repeated Rule Triggers"
            description="Triggered policy rules will appear ranked here once violations occur."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="pb-2.5">Rule ID</th>
                  <th className="pb-2.5">Category</th>
                  <th className="pb-2.5">Severity</th>
                  <th className="pb-2.5">Policy Version</th>
                  <th className="pb-2.5 text-right">Occurrences</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {metrics.top_violated_rules.map((r, i) => (
                  <tr key={`${r.rule_id}-${r.policy_version}-${i}`}>
                    <td className="py-2.5 font-mono font-semibold text-cyan-300">{r.rule_id}</td>
                    <td className="py-2.5 font-mono text-slate-300">{r.category}</td>
                    <td className="py-2.5">
                      <SeverityBadge severity={r.severity as Severity} />
                    </td>
                    <td className="py-2.5 font-mono text-slate-400">v{r.policy_version}</td>
                    <td className="py-2.5 text-right font-mono font-bold text-white">{r.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

