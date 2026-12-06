import type { FindingConfidence, InvariantStatus, RiskCategory, Severity } from '../types/api'

const RISK_STYLES: Record<RiskCategory, string> = {
  LOW: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  MEDIUM: 'bg-amber-500/10 text-amber-400 border-amber-500/30',
  HIGH: 'bg-orange-500/10 text-orange-400 border-orange-500/30',
  CRITICAL: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
}

const SEVERITY_STYLES: Record<Severity, string> = {
  INFO: 'bg-sky-500/10 text-sky-300 border-sky-500/30',
  LOW: 'bg-slate-700/40 text-slate-300 border-slate-600/40',
  MEDIUM: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
  HIGH: 'bg-orange-500/10 text-orange-300 border-orange-500/30',
  CRITICAL: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
}

const STATUS_STYLES: Record<InvariantStatus, string> = {
  PASS: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30',
  FAIL: 'bg-rose-500/15 text-rose-400 border-rose-500/40',
  INDETERMINATE: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
}

export function RiskBadge({ category }: { category: RiskCategory | null | undefined }) {
  if (!category) {
    return <span className="text-xs text-slate-500">—</span>
  }
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold tracking-wide ${RISK_STYLES[category]}`}
    >
      {category}
    </span>
  )
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold tracking-wide ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  )
}

export function StatusBadge({ status }: { status: InvariantStatus | null | undefined }) {
  if (!status) {
    return <span className="text-xs text-slate-500">—</span>
  }
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold ${STATUS_STYLES[status]}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          status === 'PASS' ? 'bg-emerald-400' : status === 'FAIL' ? 'bg-rose-400' : 'bg-amber-400'
        }`}
      />
      {status}
    </span>
  )
}

export function ConfidenceBadge({ confidence }: { confidence: FindingConfidence }) {
  const isConfirmed = confidence === 'CONFIRMED'
  return (
    <span
      className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium ${
        isConfirmed
          ? 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300'
          : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
      }`}
    >
      {confidence}
    </span>
  )
}

