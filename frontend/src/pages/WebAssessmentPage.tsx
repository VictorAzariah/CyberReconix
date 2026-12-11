import { useState } from 'react'
import { Globe, Play } from 'lucide-react'
import { api } from '../api/client'
import { CommandPreviewPanel, PreScanChecklistPanel, ProjectProfileToolbar } from '../components/AssessmentWidgets'

export function WebAssessmentPage({
  selectedProjectId,
  onSelectProject,
  onLaunched,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onLaunched: () => void
}) {
  const [showChecklist, setShowChecklist] = useState(true)
  const [urlsInput, setUrlsInput] = useState('')
  const [urlValidation, setUrlValidation] = useState<Record<string, unknown> | null>(null)
  const [confirmInvalidUrl, setConfirmInvalidUrl] = useState(false)
  const [dirToolPref, setDirToolPref] = useState('auto')
  const [burpProxy, setBurpProxy] = useState('')
  const [customWordlist, setCustomWordlist] = useState('')
  const [runNuclei, setRunNuclei] = useState(true)
  const [runDnsTls, setRunDnsTls] = useState(true)
  const [err, setErr] = useState('')

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Web Application Security Assessment</h1>
          <p className="text-xs text-zinc-400">
            HTTP/HTTPS reconnaissance, TLS &amp; security headers, CMS passive hygiene, safe Nuclei tags, and PathPlunderer directory discovery.
          </p>
        </div>
        <ProjectProfileToolbar
          selectedProjectId={selectedProjectId}
          onSelectProject={onSelectProject}
          showChecklist={showChecklist}
          onToggleChecklist={() => setShowChecklist(!showChecklist)}
        />
      </div>

      <PreScanChecklistPanel show={showChecklist} filterIds={['web_tls_assessor', 'pathplunderer_dir', 'nuclei_safe']} />

      {err && <div className="p-3 rounded border border-red-700/70 bg-red-950/50 text-red-300 text-xs">{err}</div>}

      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
        <div className="flex items-center gap-2">
          <Globe className="w-4 h-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-zinc-100">Mode 3: Web Application Targets (Domains / HTTP / HTTPS / Custom Ports)</h2>
        </div>
        <textarea
          rows={4}
          value={urlsInput}
          onChange={(e) => setUrlsInput(e.target.value)}
          placeholder={'http://127.0.0.1:8080\nhttps://app.example.com'}
          className="w-full p-3 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100 focus:border-cyan-500 outline-none"
        />
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block text-zinc-400 mb-1">Directory Discovery Order</label>
            <select value={dirToolPref} onChange={(e) => setDirToolPref(e.target.value)} className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
              <option value="auto">Auto (PathPlunderer → Gobuster → Feroxbuster → Built-in)</option>
              <option value="pathplunderer">Bundled PathPlunderer v4.3 (-m dir safe)</option>
              <option value="gobuster">Gobuster</option>
              <option value="feroxbuster">Feroxbuster</option>
              <option value="builtin">Built-in Rate-Governed Scanner</option>
            </select>
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Optional Burp Suite Proxy</label>
            <input value={burpProxy} onChange={(e) => setBurpProxy(e.target.value)} placeholder="http://127.0.0.1:8080" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Custom Wordlist Path (Defaults to common.txt)</label>
            <input value={customWordlist} onChange={(e) => setCustomWordlist(e.target.value)} placeholder="Defaults to PathPlunderer common.txt" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          </div>
        </div>
        <div className="flex flex-wrap gap-4">
          <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
            <input type="checkbox" checked={runNuclei} onChange={(e) => setRunNuclei(e.target.checked)} className="accent-cyan-500" />
            Run safe Nuclei templates (`misconfig`, `exposure`, `ssl`, `tls`, `tech`)
          </label>
          <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
            <input type="checkbox" checked={runDnsTls} onChange={(e) => setRunDnsTls(e.target.checked)} className="accent-cyan-500" />
            Include DNS/TLS posture checks
          </label>
        </div>
        {urlValidation && (
          <div className="p-3 rounded bg-[#050505] border border-zinc-800 space-y-1">
            <div className="text-emerald-400">Valid URLs: {JSON.stringify(urlValidation.valid_urls)}</div>
            {Boolean(urlValidation.requires_confirmation) && (
              <label className="flex items-center gap-2 text-amber-300">
                <input type="checkbox" checked={confirmInvalidUrl} onChange={(e) => setConfirmInvalidUrl(e.target.checked)} />
                Confirm ignoring invalid/out-of-scope entries
              </label>
            )}
          </div>
        )}
        <div className="flex gap-2">
          <button
            onClick={async () => {
              setErr('')
              try {
                setUrlValidation(await api.validateUrls(selectedProjectId, urlsInput))
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-zinc-200"
          >
            Validate URLs
          </button>
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchMode3({
                  project_id: selectedProjectId,
                  raw_urls: urlsInput,
                  confirm_ignore_invalid: confirmInvalidUrl,
                  dir_tool_preference: dirToolPref,
                  burp_proxy_url: burpProxy,
                  custom_wordlist: customWordlist || null,
                  run_nuclei: runNuclei,
                  run_dns_tls_audit: runDnsTls,
                })
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
          >
            <Play className="w-3.5 h-3.5" /> Start Web Assessment
          </button>
        </div>
      </div>

      <CommandPreviewPanel selectedProjectId={selectedProjectId} defaultTool="pathplunderer" defaultTarget="http://127.0.0.1:8080" />
    </div>
  )
}
