import type { Severity, TaskStatus } from '../types'

const SEV_STYLES: Record<Severity, string> = {
  critical: 'bg-red-950/80 text-red-300 border-red-700/60',
  high: 'bg-orange-950/80 text-orange-300 border-orange-700/60',
  medium: 'bg-amber-950/80 text-amber-300 border-amber-700/60',
  low: 'bg-sky-950/80 text-sky-300 border-sky-700/60',
  informational: 'bg-slate-800/80 text-slate-300 border-slate-600/60',
}

export function SeverityBadge({ severity }: { severity: string }) {
  const key = (severity?.toLowerCase() || 'informational') as Severity
  const cls = SEV_STYLES[key] || SEV_STYLES.informational
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold uppercase tracking-wide border ${cls}`}>
      {key}
    </span>
  )
}

const TASK_STYLES: Record<TaskStatus, string> = {
  queued: 'bg-slate-800 text-slate-300 border-slate-600/50',
  validating: 'bg-indigo-950 text-indigo-300 border-indigo-700/60',
  running: 'bg-sky-950 text-sky-300 border-sky-600/60',
  paused: 'bg-amber-950 text-amber-300 border-amber-600/60',
  completed: 'bg-emerald-950 text-emerald-300 border-emerald-700/60',
  failed: 'bg-red-950 text-red-300 border-red-700/60',
  cancelled: 'bg-zinc-900 text-zinc-400 border-zinc-700/60',
  waiting_for_approval: 'bg-purple-950 text-purple-300 border-purple-700/60',
}

export function TaskStatusBadge({ status }: { status: TaskStatus }) {
  const cls = TASK_STYLES[status] || TASK_STYLES.queued
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium uppercase border ${cls}`}>
      {status.replace(/_/g, ' ')}
    </span>
  )
}

export function VerificationBadge({ status }: { status: string }) {
  const cls =
    status === 'verified'
      ? 'bg-emerald-950/80 text-emerald-300 border-emerald-700/50'
      : status === 'unverified'
        ? 'bg-amber-950/80 text-amber-300 border-amber-700/50'
        : 'bg-red-950/70 text-red-300 border-red-700/50'
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium border ${cls}`}>
      {status}
    </span>
  )
}
