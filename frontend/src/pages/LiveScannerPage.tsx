import { useEffect, useState } from 'react'
import { OctagonX, Pause, Play, Square, Terminal } from 'lucide-react'
import { api } from '../api/client'
import { TaskStatusBadge } from '../components/Badges'
import type { ScanTask } from '../types'

function formatElapsed(start?: string | null, end?: string | null): string {
  if (!start) return '0s'
  const s = new Date(start).getTime()
  const e = end ? new Date(end).getTime() : Date.now()
  const sec = Math.max(0, Math.floor((e - s) / 1000))
  const m = Math.floor(sec / 60)
  const rem = sec % 60
  return m > 0 ? `${m}m ${rem}s` : `${rem}s`
}

export function LiveScannerPage() {
  const [tasks, setTasks] = useState<ScanTask[]>([])
  const [selectedTaskId, setSelectedTaskId] = useState<string>('')
  const [logs, setLogs] = useState<Array<{ id: number; timestamp: string; level: string; message: string }>>([])

  const refresh = async () => {
    const list = await api.listTasks()
    setTasks(list)
    if (!selectedTaskId && list[0]) setSelectedTaskId(list[0].id)
  }

  useEffect(() => {
    refresh()
    const timer = setInterval(refresh, 2500)
    const es = new EventSource('/api/tasks/stream')
    es.onmessage = () => {
      refresh()
    }
    return () => {
      clearInterval(timer)
      es.close()
    }
  }, [])

  useEffect(() => {
    if (!selectedTaskId) return
    api.getTaskLogs(selectedTaskId).then(setLogs).catch(() => {})
  }, [selectedTaskId, tasks])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Live Scanner & Process Control</h1>
          <p className="text-xs text-slate-400">Real-time task execution telemetry, terminal output, pause/resume, cancellation, and emergency stop.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={() => api.globalPause().then(refresh)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-amber-900/60 hover:bg-amber-800 border border-amber-700 text-xs text-amber-200">
            <Pause className="w-3.5 h-3.5" /> Global Pause
          </button>
          <button onClick={() => api.globalResume().then(refresh)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emerald-900/60 hover:bg-emerald-800 border border-emerald-700 text-xs text-emerald-200">
            <Play className="w-3.5 h-3.5" /> Resume All
          </button>
          <button onClick={() => api.emergencyStop().then(refresh)} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-red-700 hover:bg-red-600 text-xs font-semibold text-white">
            <OctagonX className="w-3.5 h-3.5" /> Emergency Stop All
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6 space-y-2.5 max-h-[680px] overflow-auto pr-1">
          {tasks.length === 0 && (
            <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-6 text-center text-xs text-slate-400">
              No scan tasks found. Launch an assessment from New Scan to view live progress.
            </div>
          )}
          {tasks.map((t) => {
            const isActive = ['queued', 'validating', 'running', 'paused'].includes(t.status)
            const indeterminate = Boolean(t.progress_indeterminate) || t.progress === null
            return (
              <div
                key={t.id}
                onClick={() => setSelectedTaskId(t.id)}
                className={`cursor-pointer rounded-lg border p-3.5 space-y-2.5 transition ${
                  selectedTaskId === t.id ? 'bg-sky-950/25 border-sky-500' : 'bg-[#0b1222] border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-sm font-semibold text-slate-100">{t.operation}</div>
                    <div className="text-xs text-slate-400">
                      Target: <span className="font-mono text-slate-200">{t.target}</span> &bull; Tool: <span className="text-sky-300">{t.tool}</span>
                    </div>
                  </div>
                  <TaskStatusBadge status={t.status} />
                </div>

                {/* Progress Bar (honest indeterminate when unmeasurable) */}
                <div>
                  <div className="flex justify-between text-[11px] text-slate-400 mb-1">
                    <span>Phase: {t.phase}</span>
                    <span>
                      {t.status === 'completed'
                        ? '100%'
                        : indeterminate
                          ? 'Indeterminate (external stream)'
                          : `${t.progress?.toFixed(1)}%`}
                    </span>
                  </div>
                  <div className="w-full h-1.5 bg-slate-800 rounded overflow-hidden">
                    {t.status === 'completed' ? (
                      <div className="h-full bg-emerald-500 w-full" />
                    ) : indeterminate && isActive ? (
                      <div className="h-full bg-sky-500 w-1/3 animate-pulse" />
                    ) : (
                      <div className="h-full bg-sky-500 transition-all" style={{ width: `${t.progress || 0}%` }} />
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                  <div className="flex flex-wrap gap-3">
                    <span>Ports: <strong className="text-slate-200">{t.ports_discovered}</strong></span>
                    <span>URLs: <strong className="text-slate-200">{t.urls_discovered}</strong></span>
                    <span>Findings: <strong className="text-slate-200">{t.findings_discovered}</strong></span>
                    <span>Rate: <strong className="text-slate-200">{t.current_rate} req/s</strong></span>
                    <span>Elapsed: <strong className="text-slate-200">{formatElapsed(t.started_at, t.finished_at)}</strong></span>
                  </div>
                  {isActive && (
                    <div className="flex gap-1.5" onClick={(e) => e.stopPropagation()}>
                      {t.status === 'paused' ? (
                        <button onClick={() => api.resumeTask(t.id).then(refresh)} className="px-2 py-1 rounded bg-emerald-800 text-white">Resume</button>
                      ) : (
                        <button onClick={() => api.pauseTask(t.id).then(refresh)} className="px-2 py-1 rounded bg-amber-800 text-white">Pause</button>
                      )}
                      <button onClick={() => api.cancelTask(t.id).then(refresh)} className="inline-flex items-center gap-1 px-2 py-1 rounded bg-red-800 text-white">
                        <Square className="w-2.5 h-2.5" /> Cancel
                      </button>
                    </div>
                  )}
                </div>

                {t.error_message && (
                  <div className="text-[11px] text-red-300 bg-red-950/40 border border-red-800/50 rounded px-2 py-1">
                    {t.error_message}
                  </div>
                )}
              </div>
            )
          })}
        </div>

        {/* Terminal Output Viewer */}
        <div className="lg:col-span-6 bg-[#0b1222] border border-slate-800 rounded-lg p-4 flex flex-col h-[680px]">
          <div className="flex items-center justify-between border-b border-slate-800 pb-2.5 mb-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
              <Terminal className="w-4 h-4 text-sky-400" />
              Terminal Stream {selectedTaskId ? `(${selectedTaskId})` : ''}
            </div>
            {selectedTaskId && (
              <span className="text-[11px] font-mono text-slate-400 truncate max-w-xs">
                {tasks.find((x) => x.id === selectedTaskId)?.executed_command || ''}
              </span>
            )}
          </div>
          <div className="flex-1 bg-[#050811] border border-slate-800/80 rounded p-3 font-mono text-[11px] overflow-auto space-y-1">
            {logs.length === 0 ? (
              <div className="text-slate-500">Select a task to view structured command & output logs.</div>
            ) : (
              logs.map((l) => (
                <div
                  key={l.id}
                  className={
                    l.level === 'ERROR'
                      ? 'text-red-400'
                      : l.level === 'WARN'
                        ? 'text-amber-300'
                        : 'text-slate-300'
                  }
                >
                  <span className="text-slate-600">[{l.timestamp.slice(11, 19)}]</span> [{l.level}] {l.message}
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
