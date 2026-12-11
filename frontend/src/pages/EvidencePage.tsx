import { useEffect, useState } from 'react'
import { FileTerminal, Image, RefreshCw, Terminal } from 'lucide-react'
import { api } from '../api/client'
import { TaskStatusBadge } from '../components/Badges'
import type { EvidenceData, Project, TaskStatus } from '../types'

export function EvidencePage({
  selectedProjectId,
  onSelectProject,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
}) {
  const [projects, setProjects] = useState<Project[]>([])
  const [data, setData] = useState<EvidenceData>({ artifacts: [], command_executions: [], screenshots: [] })
  const [selectedCmdId, setSelectedCmdId] = useState('')
  const [loading, setLoading] = useState(false)

  const load = async () => {
    setLoading(true)
    try {
      const res = await api.getEvidence(selectedProjectId || undefined)
      setData(res)
      if (!selectedCmdId && res.command_executions[0]) {
        setSelectedCmdId(res.command_executions[0].id)
      }
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    api.listProjects().then((list) => {
      setProjects(list)
      if (!selectedProjectId && list[0]) onSelectProject(list[0].id)
    }).catch(() => {})
  }, [])

  useEffect(() => {
    load()
  }, [selectedProjectId])

  const selectedExec = data.command_executions.find((e) => e.id === selectedCmdId) || data.command_executions[0]

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Evidence Vault &amp; Executed Commands</h1>
          <p className="text-xs text-zinc-400">
            Audit trail of exact commands executed, tool versions, exit statuses, stdout/stderr outputs, and stored evidence artifacts.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={selectedProjectId}
            onChange={(e) => onSelectProject(e.target.value)}
            className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-zinc-100"
          >
            <option value="">All Projects</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
          <button
            onClick={load}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 text-xs text-zinc-200"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${loading ? 'animate-spin' : ''}`} /> Refresh
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-6 bg-[#0A0A0A] border border-zinc-800/90 rounded-lg overflow-auto max-h-[540px]">
          <div className="p-3 border-b border-zinc-800 text-xs font-semibold text-zinc-200 flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" /> Command Executions ({data.command_executions.length})
          </div>
          <div className="divide-y divide-zinc-800/70 text-xs">
            {data.command_executions.length === 0 ? (
              <div className="p-6 text-center text-zinc-500">No command execution evidence recorded yet.</div>
            ) : (
              data.command_executions.map((ex) => (
                <div
                  key={ex.id}
                  onClick={() => setSelectedCmdId(ex.id)}
                  className={`p-3 cursor-pointer hover:bg-[#101010] space-y-1 ${selectedExec?.id === ex.id ? 'bg-cyan-950/20 border-l-2 border-cyan-500' : ''}`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-zinc-100 truncate">{ex.tool} &bull; {ex.target}</span>
                    <TaskStatusBadge status={(ex.status || 'completed') as TaskStatus} />
                  </div>
                  <div className="font-mono text-[11px] text-zinc-400 truncate">{ex.executed_command || ex.mode}</div>
                  <div className="text-[10px] text-zinc-500">
                    Version: {ex.tool_version || 'internal'} &bull; Exit: {ex.exit_code ?? '-'} &bull; {(ex.created_at || '').slice(0, 19).replace('T', ' ')}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        <div className="lg:col-span-6 bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
          <div className="flex items-center gap-2 font-semibold text-zinc-200">
            <FileTerminal className="w-4 h-4 text-emerald-400" /> Raw Execution Evidence
          </div>
          {!selectedExec ? (
            <div className="text-zinc-500 py-8 text-center">Select a command execution on the left to inspect its command &amp; output.</div>
          ) : (
            <>
              <div className="p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-[11px] text-cyan-300 break-all">
                {selectedExec.executed_command || `(in-process task ${selectedExec.mode})`}
              </div>
              <div>
                <div className="text-zinc-400 mb-1">Standard Output Tail</div>
                <pre className="p-3 rounded bg-[#050505] border border-zinc-800 font-mono text-[11px] text-zinc-300 max-h-60 overflow-auto whitespace-pre-wrap">
                  {selectedExec.stdout_tail || '(no stdout output)'}
                </pre>
              </div>
              {selectedExec.stderr_tail && (
                <div>
                  <div className="text-amber-400 mb-1">Errors / Warnings</div>
                  <pre className="p-2.5 rounded bg-[#050505] border border-amber-900/50 font-mono text-[11px] text-amber-300 max-h-36 overflow-auto whitespace-pre-wrap">
                    {selectedExec.stderr_tail}
                  </pre>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {/* Stored Artifacts */}
      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg overflow-auto">
        <div className="p-3 border-b border-zinc-800 text-xs font-semibold text-zinc-200">
          Structured Evidence Artifacts ({data.artifacts.length})
        </div>
        <table className="w-full text-left text-xs">
          <thead className="bg-[#050505] text-zinc-400 border-b border-zinc-800">
            <tr>
              <th className="p-3">Type</th>
              <th className="p-3">Tool</th>
              <th className="p-3">Target</th>
              <th className="p-3">Command</th>
              <th className="p-3">Summary</th>
              <th className="p-3">Timestamp</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-800/70">
            {data.artifacts.length === 0 ? (
              <tr><td colSpan={6} className="p-5 text-center text-zinc-500">No structured artifacts stored yet.</td></tr>
            ) : (
              data.artifacts.map((a) => (
                <tr key={a.id} className="hover:bg-[#101010]">
                  <td className="p-3 font-mono text-violet-300">{a.artifact_type}</td>
                  <td className="p-3 text-zinc-200">{a.tool} {a.tool_version ? `(${a.tool_version})` : ''}</td>
                  <td className="p-3 font-mono text-cyan-300">{a.target}</td>
                  <td className="p-3 font-mono text-[11px] text-zinc-400 max-w-xs truncate">{a.executed_command}</td>
                  <td className="p-3 text-zinc-300">{a.summary}</td>
                  <td className="p-3 text-zinc-500">{(a.created_at || '').slice(0, 19).replace('T', ' ')}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {data.screenshots.length > 0 && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2 text-xs">
          <div className="flex items-center gap-2 font-semibold text-zinc-200">
            <Image className="w-4 h-4 text-fuchsia-400" /> Referenced Evidence Screenshots ({data.screenshots.length})
          </div>
          <div className="space-y-1.5">
            {data.screenshots.map((s) => (
              <div key={s.id} className="p-2.5 rounded bg-[#050505] border border-zinc-800 flex justify-between">
                <span className="text-zinc-200">{s.title} — {s.asset}</span>
                <span className="font-mono text-zinc-400">{s.screenshot_path}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
