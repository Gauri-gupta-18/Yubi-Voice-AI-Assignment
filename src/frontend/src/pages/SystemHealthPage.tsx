import { useCallback, useEffect, useState } from 'react'
import { Activity, Cpu, Database, Layers, ServerCrash, ShieldCheck } from 'lucide-react'
import { voiceGuardApi } from '../api/client'
import type { SystemStatus } from '../types/api'
import { EmptyState, ErrorBanner, LoadingState, formatUtc } from '../components/StateViews'

export function SystemHealthPage({ refreshToken }: { refreshToken: number }) {
  const [status, setStatus] = useState<SystemStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setStatus(await voiceGuardApi.getSystemStatus())
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to fetch system health')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load, refreshToken])

  if (loading && !status) return <LoadingState label="Probing backend system health..." />
  if (error) return <ErrorBanner message={error} onRetry={() => void load()} />
  if (!status) return null

  return (
    <div className="space-y-6">
      {/* Top Health Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/80 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>API & DB Health</span>
            <Database className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 font-mono text-xl font-bold uppercase text-emerald-400">
            {status.api_status}
          </div>
          <div className="mt-1 font-mono text-[11px] text-slate-400">
            {status.database_dialect} · {status.database_status}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/80 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Processing Queue</span>
            <Layers className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 font-mono text-xl font-bold text-white">
            {status.running_batch_jobs} running
          </div>
          <div className="mt-1 font-mono text-[11px] text-slate-400">
            {status.total_batch_jobs} total batch job(s)
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/80 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Failed Jobs / DLQ</span>
            <ServerCrash className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 font-mono text-xl font-bold text-white">
            {status.failed_batch_jobs} failed
          </div>
          <div className="mt-1 font-mono text-[11px] text-slate-400">
            {status.quarantined_inputs} quarantined payload(s)
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/80 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Throughput & Latency</span>
            <Activity className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-2 font-mono text-xl font-bold text-white">
            {status.calls_per_minute.toFixed(2)} / min
          </div>
          <div className="mt-1 font-mono text-[11px] text-slate-400">
            Avg latency {status.average_latency_ms.toFixed(2)} ms
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/80 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Worker & Audit Chain</span>
            <Cpu className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 font-mono text-xl font-bold text-white">
            {status.worker_info.active_threads} threads
          </div>
          <div className="mt-1 flex items-center gap-1.5 font-mono text-[11px] text-emerald-400">
            <ShieldCheck className="h-3.5 w-3.5" />
            {status.audit_chain_valid ? 'Audit Chain Valid' : 'Chain Broken'}
          </div>
        </div>
      </div>

      {/* Worker & Runtime Details + Registered Policies */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
          <h2 className="mb-3 text-sm font-semibold text-white">Worker & Execution Runtime</h2>
          <div className="grid grid-cols-2 gap-3 font-mono text-xs">
            <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
              <div className="text-[10px] uppercase text-slate-500">Process ID</div>
              <div className="mt-1 text-slate-200">{status.worker_info.pid}</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
              <div className="text-[10px] uppercase text-slate-500">Python Runtime</div>
              <div className="mt-1 text-slate-200">{status.worker_info.python_version}</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
              <div className="text-[10px] uppercase text-slate-500">Execution Mode</div>
              <div className="mt-1 text-cyan-300">{status.worker_info.execution_mode}</div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-obsidian-950 p-3">
              <div className="text-[10px] uppercase text-slate-500">Batch Chunk Size</div>
              <div className="mt-1 text-slate-200">{status.worker_info.batch_chunk_size}</div>
            </div>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
          <h2 className="mb-3 text-sm font-semibold text-white">Registered Safety Policies</h2>
          <div className="space-y-2">
            {status.registered_policies.map((p) => (
              <div
                key={p.version}
                className="flex items-center justify-between rounded-lg border border-slate-800 bg-obsidian-950 px-3 py-2.5 text-xs"
              >
                <div>
                  <div className="flex items-center gap-2 font-mono">
                    <span className="font-semibold text-white">{p.policy_id}</span>
                    <span className="text-cyan-300">v{p.version}</span>
                    {p.is_active && (
                      <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-300">
                        ACTIVE
                      </span>
                    )}
                  </div>
                  <p className="mt-0.5 text-[11px] text-slate-400">{p.description}</p>
                </div>
                <span className="font-mono text-[10px] text-slate-500">
                  {p.policy_sha256.slice(0, 12)}…
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Batch Job Queue History */}
      <div className="rounded-xl border border-slate-800/80 bg-obsidian-900/70 p-5">
        <h2 className="mb-3 text-sm font-semibold text-white">Batch Processing Queue & Job History</h2>
        {status.recent_batches.length === 0 ? (
          <EmptyState
            title="No Batch Jobs Executed"
            description="Batch jobs submitted to POST /api/v1/calls/batch will appear here with queue & failure telemetry."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="pb-2.5">Batch Source</th>
                  <th className="pb-2.5">Status</th>
                  <th className="pb-2.5">Policy</th>
                  <th className="pb-2.5 text-right">Total</th>
                  <th className="pb-2.5 text-right">Audited</th>
                  <th className="pb-2.5 text-right">Duplicates</th>
                  <th className="pb-2.5 text-right">Quarantined</th>
                  <th className="pb-2.5 text-right">Started</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {status.recent_batches.map((b) => (
                  <tr key={b.id}>
                    <td className="py-2.5 text-cyan-300">{b.source_name}</td>
                    <td className="py-2.5">
                      <span
                        className={`rounded border px-2 py-0.5 text-[10px] ${
                          b.status === 'COMPLETED'
                            ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                            : b.status === 'FAILED'
                              ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                              : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                        }`}
                      >
                        {b.status}
                      </span>
                    </td>
                    <td className="py-2.5 text-slate-400">v{b.policy_version}</td>
                    <td className="py-2.5 text-right text-slate-200">{b.total_records}</td>
                    <td className="py-2.5 text-right text-emerald-300">{b.processed_count}</td>
                    <td className="py-2.5 text-right text-slate-400">{b.duplicate_count}</td>
                    <td className="py-2.5 text-right text-amber-300">{b.quarantined_count}</td>
                    <td className="py-2.5 text-right text-[11px] text-slate-400">
                      {formatUtc(b.started_at)}
                    </td>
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

