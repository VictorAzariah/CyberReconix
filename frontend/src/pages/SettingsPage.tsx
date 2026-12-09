import { useEffect, useState } from 'react'
import { ArchiveRestore, Check, KeyRound, RefreshCw, Save, Trash2 } from 'lucide-react'
import { api } from '../api/client'
import type { AIConfigPublic, GlobalSettings } from '../types'

export function SettingsPage() {
  const [settings, setSettings] = useState<GlobalSettings | null>(null)
  const [aiCfg, setAiCfg] = useState<AIConfigPublic | null>(null)
  const [openrouterKeyInput, setOpenrouterKeyInput] = useState('')
  const [ollamaModels, setOllamaModels] = useState<string[]>([])
  const [testResult, setTestResult] = useState('')
  const [updateStatus, setUpdateStatus] = useState<{
    installed_version: string
    latest_version: string
    update_available: boolean
    configured: boolean
    release_notes: string
    error: string | null
  } | null>(null)
  const [backups, setBackups] = useState<Array<{ filename: string; size_bytes: number }>>([])
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')

  const loadAll = async () => {
    const [s, a, b] = await Promise.all([api.getSettings(), api.getAIConfig(), api.listBackups()])
    setSettings(s)
    setAiCfg(a)
    setBackups(b)
  }

  useEffect(() => {
    loadAll()
  }, [])

  const handleSaveSettings = async () => {
    if (!settings) return
    setErr('')
    const saved = await api.updateSettings(settings)
    setSettings(saved)
    setMsg('Global scanning, wordlist, and tool path settings saved.')
  }

  const handleSaveAI = async () => {
    if (!aiCfg) return
    setErr('')
    const updated = await api.updateAIConfig({
      provider: aiCfg.provider,
      openrouter_api_key: openrouterKeyInput || null,
      openrouter_model: aiCfg.openrouter_model,
      openrouter_custom_model: aiCfg.openrouter_custom_model,
      openrouter_disclosure_accepted: aiCfg.openrouter_disclosure_accepted,
      ollama_url: aiCfg.ollama_url,
      ollama_model: aiCfg.ollama_model,
    })
    setAiCfg(updated)
    setOpenrouterKeyInput('')
    setMsg('AI settings saved. Keys are stored in OS credential protection (never localStorage).')
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-100">Application Settings, AI & Updates</h1>
        <p className="text-xs text-slate-400">Configure global scan limits, paths, optional OpenRouter/Ollama AI assistants, and GitHub backups/updates.</p>
      </div>

      {msg && <div className="p-3 rounded border border-emerald-800 bg-emerald-950/40 text-emerald-300 text-xs">{msg}</div>}
      {err && <div className="p-3 rounded border border-red-800 bg-red-950/40 text-red-300 text-xs">{err}</div>}

      {/* Global Scanning Limits & Paths */}
      {settings && (
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Global Scanning Limits, Wordlists & Reports</h2>
            <button onClick={handleSaveSettings} className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-sky-600 hover:bg-sky-500 text-white font-semibold">
              <Save className="w-3.5 h-3.5" /> Save Settings
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div>
              <label className="block text-slate-400 mb-1">Global Rate Limit (req/s)</label>
              <input type="number" step="0.5" value={settings.global_rate_limit_rps} onChange={(e) => setSettings({ ...settings, global_rate_limit_rps: parseFloat(e.target.value) || 5 })} className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Max Concurrent Tasks</label>
              <input type="number" min={1} max={10} value={settings.max_concurrent_tasks} onChange={(e) => setSettings({ ...settings, max_concurrent_tasks: parseInt(e.target.value, 10) || 3 })} className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Request Timeout (sec)</label>
              <input type="number" value={settings.request_timeout_sec} onChange={(e) => setSettings({ ...settings, request_timeout_sec: parseFloat(e.target.value) || 10 })} className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Custom Wordlist Path</label>
              <input value={settings.custom_wordlist_path} onChange={(e) => setSettings({ ...settings, custom_wordlist_path: e.target.value })} placeholder="Optional override for common.txt" className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Report Organization Name</label>
              <input value={settings.report_organization} onChange={(e) => setSettings({ ...settings, report_organization: e.target.value })} className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">GitHub Repo (owner/AegisScope)</label>
              <input value={settings.github_repo} onChange={(e) => setSettings({ ...settings, github_repo: e.target.value })} placeholder="username/AegisScope" className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100" />
            </div>
          </div>
        </div>
      )}

      {/* Optional AI Integration */}
      {aiCfg && (
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Optional AI Assistant (OpenRouter & Local Ollama)</h2>
              <p className="text-slate-400">Core scanning works completely without AI. AI cannot execute shell commands, alter scope, or start scans.</p>
            </div>
            <button onClick={handleSaveAI} className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-indigo-600 hover:bg-indigo-500 text-white font-semibold">
              <Check className="w-3.5 h-3.5" /> Save AI Config
            </button>
          </div>

          <div className="flex flex-wrap gap-3">
            {(['none', 'ollama', 'openrouter'] as const).map((prov) => (
              <label key={prov} className={`px-3 py-1.5 rounded border cursor-pointer capitalize ${aiCfg.provider === prov ? 'border-indigo-500 bg-indigo-950/50 text-indigo-200' : 'border-slate-800 bg-[#070c18] text-slate-400'}`}>
                <input type="radio" className="mr-1.5" checked={aiCfg.provider === prov} onChange={() => setAiCfg({ ...aiCfg, provider: prov })} />
                {prov === 'none' ? 'Disabled (Default)' : prov}
              </label>
            ))}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Ollama Local */}
            <div className="bg-[#070c18] border border-slate-800 rounded p-3.5 space-y-2.5">
              <div className="font-semibold text-slate-200">Ollama (Local Offline Server)</div>
              <input value={aiCfg.ollama_url} onChange={(e) => setAiCfg({ ...aiCfg, ollama_url: e.target.value })} placeholder="http://127.0.0.1:11434" className="w-full p-2 rounded bg-[#0b1222] border border-slate-700 font-mono text-slate-100" />
              <div className="flex gap-2">
                <input value={aiCfg.ollama_model} onChange={(e) => setAiCfg({ ...aiCfg, ollama_model: e.target.value })} placeholder="llama3.1" className="flex-1 p-2 rounded bg-[#0b1222] border border-slate-700 font-mono text-slate-100" />
                <button
                  onClick={async () => {
                    const r = await api.testOllama(aiCfg.ollama_url)
                    setOllamaModels(r.models || [])
                    setTestResult(r.connected ? `Ollama connected (${r.models.length} models discovered)` : `Ollama error: ${r.error}`)
                  }}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                >
                  Test & Discover
                </button>
              </div>
              {ollamaModels.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {ollamaModels.map((m) => (
                    <button key={m} onClick={() => setAiCfg({ ...aiCfg, ollama_model: m })} className="px-2 py-0.5 rounded bg-slate-800 text-sky-300 font-mono">
                      {m}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* OpenRouter */}
            <div className="bg-[#070c18] border border-slate-800 rounded p-3.5 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200 flex items-center gap-1.5"><KeyRound className="w-3.5 h-3.5 text-amber-400" /> OpenRouter (OS Credential Vault)</span>
                {aiCfg.openrouter_has_key && (
                  <button
                    onClick={async () => {
                      const updated = await api.clearAICredentials()
                      setAiCfg(updated)
                      setMsg('OpenRouter key removed from OS vault.')
                    }}
                    className="inline-flex items-center gap-1 text-red-400 hover:underline"
                  >
                    <Trash2 className="w-3 h-3" /> Clear Key ({aiCfg.openrouter_key_masked})
                  </button>
                )}
              </div>
              <input
                type="password"
                value={openrouterKeyInput}
                onChange={(e) => setOpenrouterKeyInput(e.target.value)}
                placeholder={aiCfg.openrouter_has_key ? 'Stored securely (enter new key to replace)' : 'Enter sk-or-v1-...'}
                className="w-full p-2 rounded bg-[#0b1222] border border-slate-700 font-mono text-slate-100"
              />
              <div className="flex gap-2">
                <input value={aiCfg.openrouter_model} onChange={(e) => setAiCfg({ ...aiCfg, openrouter_model: e.target.value })} placeholder="openai/gpt-4o-mini" className="flex-1 p-2 rounded bg-[#0b1222] border border-slate-700 font-mono text-slate-100" />
                <button
                  onClick={async () => {
                    const r = await api.testOpenRouter()
                    setTestResult(r.connected ? `OpenRouter connected (usage: ${r.usage ?? 0})` : `OpenRouter error: ${r.error}`)
                  }}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
                >
                  Test Connection
                </button>
              </div>
              <label className="flex items-start gap-2 text-[11px] text-amber-300/90">
                <input
                  type="checkbox"
                  checked={aiCfg.openrouter_disclosure_accepted}
                  onChange={(e) => setAiCfg({ ...aiCfg, openrouter_disclosure_accepted: e.target.checked })}
                />
                <span>{aiCfg.openrouter_disclosure_text}</span>
              </label>
            </div>
          </div>

          {testResult && <div className="p-2.5 rounded bg-slate-900 border border-slate-700 text-sky-300">{testResult}</div>}
        </div>
      )}

      {/* Application Update & Backup/Rollback */}
      <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Update Application & Data Backups</h2>
            <p className="text-slate-400">Checks GitHub releases/tags safely and backs up local project databases outside replaceable source code.</p>
          </div>
          <div className="flex gap-2">
            <button
              onClick={async () => {
                const b = await api.createBackup()
                setMsg(`Backup created: ${b.filename} (${b.size_bytes} bytes)`)
                setBackups(await api.listBackups())
              }}
              className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200"
            >
              Create Backup
            </button>
            <button
              onClick={async () => {
                const res = await api.checkUpdates(settings?.github_repo || '')
                setUpdateStatus(res)
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-sky-600 hover:bg-sky-500 text-white font-semibold"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Check GitHub Updates
            </button>
          </div>
        </div>

        {updateStatus && (
          <div className="bg-[#070c18] border border-slate-800 rounded p-3 space-y-1">
            <div>Installed Version: <strong>v{updateStatus.installed_version}</strong> &bull; Latest Available: <strong>v{updateStatus.latest_version}</strong></div>
            {updateStatus.error && <div className="text-amber-300">{updateStatus.error}</div>}
            {updateStatus.release_notes && <pre className="text-[11px] text-slate-400 mt-1 whitespace-pre-wrap">{updateStatus.release_notes}</pre>}
          </div>
        )}

        {backups.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-slate-400 font-medium">Available Data Backups (Rollback)</div>
            {backups.map((b) => (
              <div key={b.filename} className="bg-[#070c18] border border-slate-800 rounded px-3 py-2 flex items-center justify-between">
                <span className="font-mono text-slate-300">{b.filename} ({b.size_bytes} bytes)</span>
                <button
                  onClick={async () => {
                    await api.restoreBackup(b.filename)
                    setMsg(`Restored backup: ${b.filename}`)
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-800 hover:bg-amber-700 text-white"
                >
                  <ArchiveRestore className="w-3 h-3" /> Restore
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
