import { useEffect, useState } from 'react'
import { CheckCircle2, RefreshCw, XCircle } from 'lucide-react'
import { api } from '../api/client'
import type { ToolsSummary } from '../types'

export function ToolManagerPage() {
  const [summary, setSummary] = useState<ToolsSummary | null>(null)
  const [loading, setLoading] = useState(false)

  const load = async () => {
    setLoading(true)
    try {
      setSummary(await api.checkTools())
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Tool Manager & Compatibility</h1>
          <p className="text-xs text-slate-400">Cross-platform detection of external security binaries, versions, wordlists, and built-in safe capabilities.</p>
        </div>
        <button
          onClick={load}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} /> Check All Tools
        </button>
      </div>

      {summary && (
        <>
          {/* Built-in Engines & Wordlist */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4 space-y-2 text-xs">
              <h2 className="text-sm font-semibold text-slate-100">Built-in AegisScope Engines (Always Active)</h2>
              {summary.builtin_modules.map((m) => (
                <div key={m.name} className="flex items-start justify-between gap-3 bg-[#070c18] border border-slate-800/80 rounded p-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="font-mono text-emerald-300">{m.name}</div>
                    <div className="text-slate-400 break-words">{m.description}</div>
                  </div>
                  <span className="shrink-0 px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-700/50 text-[10px] uppercase">Active</span>
                </div>
              ))}
            </div>
            <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4 space-y-2 text-xs">
              <h2 className="text-sm font-semibold text-slate-100">Platform & Wordlist Detection</h2>
              <div className="bg-[#070c18] border border-slate-800 rounded p-3 space-y-1.5">
                <div><strong className="text-slate-300">Host OS:</strong> {summary.platform}</div>
                <div><strong className="text-slate-300">Wordlist Source:</strong> {summary.wordlist.source || 'none'}</div>
                <div className="break-all"><strong className="text-slate-300">Active Wordlist Path:</strong> <span className="font-mono text-sky-300">{summary.wordlist.path || 'Not found'}</span></div>
              </div>
              <p className="text-slate-400">
                External adapters are optional. When an external binary is missing, AegisScope accurately reports it as missing and uses built-in safe capabilities where available.
              </p>
            </div>
          </div>

          {/* External Tool Adapters Table */}
          <div className="bg-[#0b1222] border border-slate-800 rounded-lg overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#070c18] text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="p-3">Tool</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Installed Version</th>
                  <th className="p-3">Latest Baseline</th>
                  <th className="p-3">Path / Compatibility</th>
                  <th className="p-3">Official Install Command</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {summary.tools.map((t) => (
                  <tr key={t.name} className="hover:bg-slate-900/40">
                    <td className="p-3">
                      <div className="font-semibold text-slate-100">{t.display_name}</div>
                      <div className="text-[11px] text-slate-400">{t.mandatory ? 'Mandatory' : 'Optional'} &bull; {t.description}</div>
                    </td>
                    <td className="p-3">
                      {t.installed ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                          <CheckCircle2 className="w-4 h-4" /> Installed
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-400 font-medium">
                          <XCircle className="w-4 h-4" /> Missing
                        </span>
                      )}
                    </td>
                    <td className="p-3 font-mono text-slate-300">{t.version || '-'}</td>
                    <td className="p-3 font-mono text-slate-400">{t.latest_known_version}</td>
                    <td className="p-3">
                      <div className="font-mono text-[11px] text-sky-300 break-all">{t.executable_path || 'Not detected'}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{t.compatibility_note}</div>
                    </td>
                    <td className="p-3">
                      <code className="block text-[11px] bg-[#070c18] border border-slate-800 rounded p-1.5 text-slate-300">
                        {summary.platform === 'Windows' ? t.install_instructions.windows : t.install_instructions.linux}
                      </code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  )
}
