import { useEffect, useState } from 'react'
import { CheckCircle2, Container, DownloadCloud, RefreshCw, RotateCcw, Terminal, XCircle } from 'lucide-react'
import { api } from '../api/client'
import type { DockerStatus, ToolsSummary } from '../types'

export function ToolManagerPage() {
  const [summary, setSummary] = useState<ToolsSummary | null>(null)
  const [dockerStatus, setDockerStatus] = useState<DockerStatus | null>(null)
  const [selectedContainer, setSelectedContainer] = useState('')
  const [containerLogs, setContainerLogs] = useState('')
  const [loading, setLoading] = useState(false)
  const [updating, setUpdating] = useState(false)
  const [updateMsg, setUpdateMsg] = useState('')

  const load = async (envProbes = true) => {
    setLoading(true)
    try {
      const [ts, ds] = await Promise.all([api.checkTools(envProbes), api.getDockerStatus()])
      setSummary(ts)
      setDockerStatus(ds)
      if (!selectedContainer && ds.containers[0]) {
        setSelectedContainer(ds.containers[0].name)
      }
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load(true)
  }, [])

  useEffect(() => {
    if (!selectedContainer) return
    api.getDockerLogs(selectedContainer).then((r) => setContainerLogs(r.logs || r.error || '')).catch(() => {})
  }, [selectedContainer, dockerStatus])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Tool Manager, Cross-Environment Status &amp; Docker Health</h1>
          <p className="text-xs text-zinc-400">
            Read-only health verification (`--check-tool-status`), safe package updates (`--update-tools`), PathPlunderer wordlists, and live Docker workers.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => load(true)}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-black"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Check All Tools
          </button>
          <button
            onClick={async () => {
              setUpdating(true)
              setUpdateMsg('')
              try {
                const res = await api.updateTools(undefined, Boolean(dockerStatus?.docker_available))
                setUpdateMsg(`Completed in ${res.mode} mode. Log: ${res.log_file}`)
                await load(true)
              } catch (e) {
                setUpdateMsg(`Update error: ${(e as Error).message}`)
              } finally {
                setUpdating(false)
              }
            }}
            disabled={updating}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-xs font-semibold text-emerald-400"
          >
            <DownloadCloud className="w-3.5 h-3.5" /> {updating ? 'Updating...' : 'Update Eligible Tools'}
          </button>
        </div>
      </div>

      {updateMsg && (
        <div className="p-3 rounded border border-emerald-800 bg-emerald-950/30 text-emerald-300 text-xs">{updateMsg}</div>
      )}

      {summary && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2 text-xs">
              <h2 className="text-sm font-semibold text-zinc-100">Built-in CyberReconix Engines (Always Active)</h2>
              {summary.builtin_modules.map((m) => (
                <div key={m.name} className="flex items-start justify-between gap-3 bg-[#050505] border border-zinc-800/80 rounded p-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="font-mono text-emerald-400">{m.name}</div>
                    <div className="text-zinc-400 break-words">{m.description}</div>
                  </div>
                  <span className="shrink-0 px-2 py-0.5 rounded bg-emerald-950/80 text-emerald-300 border border-emerald-700/50 text-[10px] uppercase">Active</span>
                </div>
              ))}
            </div>
            <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2 text-xs">
              <h2 className="text-sm font-semibold text-zinc-100">Platform &amp; Bundled PathPlunderer Wordlists ({summary.wordlists_count ?? 0})</h2>
              <div className="bg-[#050505] border border-zinc-800 rounded p-3 space-y-1.5">
                <div><strong className="text-zinc-300">Host OS:</strong> {summary.platform}</div>
                <div><strong className="text-zinc-300">Default Wordlist Source:</strong> {summary.wordlist.source || 'none'}</div>
                <div className="break-all"><strong className="text-zinc-300">Active common.txt Path:</strong> <span className="font-mono text-cyan-300">{summary.wordlist.path || 'Not found'}</span></div>
              </div>
              <p className="text-zinc-400">
                Bundled wordlists include PathPlunderer directory, API, tech-stack, and subdomain discovery lists. Offensive LFI/fuzz payload lists are excluded by safety policy, and existing custom local PathPlunderer/EndpointGalaxy code is preserved across updates.
              </p>
            </div>
          </div>

          <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#050505] text-zinc-400 border-b border-zinc-800">
                <tr>
                  <th className="p-3">Tool</th>
                  <th className="p-3">Host Status</th>
                  <th className="p-3">Version / Pinned</th>
                  <th className="p-3">Method / Deps</th>
                  <th className="p-3">Docker / Kali WSL</th>
                  <th className="p-3">Path / Compatibility</th>
                  <th className="p-3">Official Install Command</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/70">
                {summary.tools.map((t) => (
                  <tr key={t.name} className="hover:bg-[#101010]">
                    <td className="p-3">
                      <div className="font-semibold text-zinc-100">{t.display_name}</div>
                      <div className="text-[11px] text-zinc-400">{t.mandatory ? 'Bundled / Core' : 'Optional'} &bull; {t.description}</div>
                    </td>
                    <td className="p-3">
                      {t.installed ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                          <CheckCircle2 className="w-4 h-4" /> {t.health_status || 'healthy'}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-400 font-medium">
                          <XCircle className="w-4 h-4" /> Missing
                        </span>
                      )}
                    </td>
                    <td className="p-3 font-mono text-zinc-300">
                      <div>{t.version || '-'}</div>
                      <div className="text-[10px] text-zinc-500">Pinned: {t.pinned_verified_version || t.latest_known_version}</div>
                    </td>
                    <td className="p-3 text-[11px] text-zinc-300">
                      <div>{t.install_method || '-'}</div>
                      <div className="text-zinc-500">{t.dependency_status || '-'}</div>
                    </td>
                    <td className="p-3 text-[11px]">
                      <div className={t.docker_available ? 'text-emerald-400' : 'text-zinc-400'}>
                        Docker: {t.docker_available ? 'Running' : (t.docker_image_service || 'Host only')}
                      </div>
                      <div className={t.kali_wsl_available ? 'text-cyan-400' : 'text-zinc-500'}>
                        Kali WSL: {t.kali_wsl_available === true ? 'Installed' : t.kali_wsl_available === false ? 'Not installed' : '-'}
                      </div>
                    </td>
                    <td className="p-3">
                      <div className="font-mono text-[11px] text-cyan-300 break-all">{t.executable_path || 'Not detected'}</div>
                      <div className="text-[11px] text-zinc-400 mt-0.5">{t.compatibility_note}</div>
                    </td>
                    <td className="p-3 font-mono text-[11px] text-zinc-300 max-w-xs break-words">
                      {summary.platform === 'Windows' ? t.install_instructions.windows : t.install_instructions.linux}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}

      {/* Embedded Docker Containers Health & Logs */}
      {dockerStatus && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 font-semibold text-zinc-100">
              <Container className="w-4 h-4 text-violet-400" />
              Docker Compose Cluster ({dockerStatus.docker_available ? 'Connected' : 'Unavailable'})
            </div>
            <span className="text-zinc-400">
              CPU: {dockerStatus.resources.cpu_percent}% &bull; RAM: {dockerStatus.resources.memory_used_gb}/{dockerStatus.resources.memory_total_gb} GB
            </span>
          </div>
          {dockerStatus.error && (
            <div className="p-3 rounded border border-amber-800/60 bg-amber-950/30 text-amber-200">{dockerStatus.error}</div>
          )}
          {dockerStatus.containers.length > 0 && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-5 bg-[#050505] border border-zinc-800 rounded overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead className="bg-[#101010] text-zinc-400 border-b border-zinc-800">
                    <tr><th className="p-2.5">Service</th><th className="p-2.5">State</th><th className="p-2.5">Action</th></tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800">
                    {dockerStatus.containers.map((c) => (
                      <tr
                        key={c.id}
                        onClick={() => setSelectedContainer(c.name)}
                        className={`cursor-pointer hover:bg-[#101010] ${selectedContainer === c.name ? 'bg-cyan-950/25' : ''}`}
                      >
                        <td className="p-2.5"><div className="font-semibold text-zinc-200">{c.service}</div><div className="text-[10px] text-zinc-500">{c.name}</div></td>
                        <td className="p-2.5 text-emerald-400">{c.status} ({c.health})</td>
                        <td className="p-2.5" onClick={(e) => e.stopPropagation()}>
                          <button
                            onClick={() => api.restartDockerContainer(c.name).then(() => load(false))}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#101010] border border-zinc-700 text-zinc-200"
                          >
                            <RotateCcw className="w-3 h-3" /> Restart
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="lg:col-span-7 bg-[#050505] border border-zinc-800 rounded p-3 flex flex-col">
                <div className="flex items-center gap-1.5 text-zinc-300 font-semibold mb-2">
                  <Terminal className="w-3.5 h-3.5 text-cyan-400" /> Container Logs: {selectedContainer || 'none'}
                </div>
                <pre className="text-[11px] font-mono text-zinc-300 max-h-60 overflow-auto whitespace-pre-wrap">
                  {containerLogs || '(no logs available)'}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
