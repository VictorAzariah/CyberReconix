import { useEffect, useState } from 'react'
import { Container, Cpu, HardDrive, RefreshCw, RotateCcw, Terminal } from 'lucide-react'
import { api } from '../api/client'
import type { DockerStatus } from '../types'

export function DockerHealthPage() {
  const [status, setStatus] = useState<DockerStatus | null>(null)
  const [selectedName, setSelectedName] = useState('')
  const [logs, setLogs] = useState('')
  const [msg, setMsg] = useState('')

  const load = async () => {
    const s = await api.getDockerStatus()
    setStatus(s)
    if (!selectedName && s.containers[0]) {
      setSelectedName(s.containers[0].name)
    }
  }

  useEffect(() => {
    load()
    const timer = setInterval(load, 8000)
    return () => clearInterval(timer)
  }, [])

  useEffect(() => {
    if (!selectedName) return
    api.getDockerLogs(selectedName).then((r) => setLogs(r.logs || r.error || '')).catch(() => {})
  }, [selectedName, status])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Docker Health, Workers & Container Logs</h1>
          <p className="text-xs text-zinc-400">Monitor modular Docker Compose services, host CPU/RAM pressure, container logs, and restart failed workers.</p>
        </div>
        <button onClick={load} className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white">
          <RefreshCw className="w-3.5 h-3.5" /> Refresh Status
        </button>
      </div>

      {msg && <div className="p-3 rounded border border-emerald-800 bg-emerald-950/40 text-emerald-300 text-xs">{msg}</div>}

      {status && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-4 flex items-center justify-between">
              <div>
                <div className="text-zinc-400">Execution Mode</div>
                <div className="text-base font-bold text-zinc-100 mt-1">
                  {status.docker_available ? 'Docker Compose Connected' : 'Native Local Mode'}
                </div>
              </div>
              <Container className={`w-6 h-6 ${status.docker_available ? 'text-emerald-400' : 'text-amber-400'}`} />
            </div>
            <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-4 flex items-center justify-between">
              <div>
                <div className="text-zinc-400">Host CPU Utilization</div>
                <div className="text-base font-bold text-zinc-100 mt-1">{status.resources.cpu_percent}%</div>
              </div>
              <Cpu className="w-6 h-6 text-cyan-400" />
            </div>
            <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-4 flex items-center justify-between">
              <div>
                <div className="text-zinc-400">Memory Usage (16 GB Aware)</div>
                <div className="text-base font-bold text-zinc-100 mt-1">
                  {status.resources.memory_used_gb} / {status.resources.memory_total_gb} GB ({status.resources.memory_percent}%)
                </div>
              </div>
              <HardDrive className="w-6 h-6 text-violet-400" />
            </div>
          </div>

          {status.error && (
            <div className="p-3.5 rounded border border-amber-800/70 bg-amber-950/30 text-amber-200 text-xs">
              {status.error} Start Docker stack anytime via <code className="text-cyan-300">docker compose up -d --build</code>.
            </div>
          )}

          {status.containers.length > 0 && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-6 bg-[#0A0A0A] border border-zinc-800 rounded-lg overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#050505] text-zinc-400 border-b border-zinc-800">
                    <tr>
                      <th className="p-3">Container</th>
                      <th className="p-3">Status</th>
                      <th className="p-3">Health</th>
                      <th className="p-3">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/70">
                    {status.containers.map((c) => (
                      <tr
                        key={c.id}
                        onClick={() => setSelectedName(c.name)}
                        className={`cursor-pointer hover:bg-zinc-900/40 ${selectedName === c.name ? 'bg-cyan-950/30' : ''}`}
                      >
                        <td className="p-3">
                          <div className="font-semibold text-zinc-100">{c.service}</div>
                          <div className="font-mono text-[11px] text-zinc-500">{c.name}</div>
                        </td>
                        <td className="p-3 capitalize text-emerald-300">{c.status}</td>
                        <td className="p-3 text-zinc-300">{c.health}</td>
                        <td className="p-3" onClick={(e) => e.stopPropagation()}>
                          <button
                            onClick={async () => {
                              const r = await api.restartDockerContainer(c.name)
                              setMsg(r.status === 'ok' ? `Restarted ${c.name}` : `Restart failed: ${r.error}`)
                              await load()
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-200"
                          >
                            <RotateCcw className="w-3 h-3" /> Restart
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="lg:col-span-6 bg-[#0A0A0A] border border-zinc-800 rounded-lg p-4 flex flex-col h-[420px]">
                <div className="flex items-center gap-2 text-xs font-semibold text-zinc-200 border-b border-zinc-800 pb-2 mb-2">
                  <Terminal className="w-4 h-4 text-cyan-400" /> Container Logs ({selectedName || 'none'})
                </div>
                <pre className="flex-1 bg-[#050505] border border-zinc-800 rounded p-3 font-mono text-[11px] text-zinc-300 overflow-auto whitespace-pre-wrap">
                  {logs || 'No log lines available.'}
                </pre>
              </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}
