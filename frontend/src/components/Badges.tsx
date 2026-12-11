import type { Severity, TaskStatus } from '../types'

const SEV_STYLES: Record<Severity, string> = {
  critical: 'bg-red-950/90 text-red-400 border-red-700/70',
  high: 'bg-orange-950/90 text-orange-400 border-orange-700/70',
  medium: 'bg-amber-950/90 text-amber-400 border-amber-700/70',
  low: 'bg-cyan-950/90 text-cyan-300 border-cyan-700/70',
  informational: 'bg-zinc-900 text-zinc-300 border-zinc-700',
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
  queued: 'bg-zinc-900 text-zinc-300 border-zinc-700',
  validating: 'bg-violet-950/90 text-violet-300 border-violet-700/70',
  running: 'bg-cyan-950/90 text-cyan-300 border-cyan-600/70',
  paused: 'bg-amber-950/90 text-amber-300 border-amber-600/70',
  completed: 'bg-emerald-950/90 text-emerald-400 border-emerald-700/70',
  failed: 'bg-red-950/90 text-red-400 border-red-700/70',
  cancelled: 'bg-zinc-900 text-zinc-400 border-zinc-700',
  waiting_for_approval: 'bg-fuchsia-950/90 text-fuchsia-300 border-fuchsia-700/70',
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
      ? 'bg-emerald-950/90 text-emerald-400 border-emerald-700/60'
      : status === 'unverified'
        ? 'bg-amber-950/90 text-amber-300 border-amber-700/60'
        : 'bg-red-950/90 text-red-400 border-red-700/60'
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium border ${cls}`}>
      {status}
    </span>
  )
}
