import { useEffect, useState } from 'react'
import { Activity, CheckCircle2, KeyRound, Play, RefreshCw, Send, Shield, Terminal, Trash2, XCircle } from 'lucide-react'
import { api } from '../api/client'
import type { BurpConfig, Project } from '../types'

export function BurpSuitePage({
  selectedProjectId,
  onSelectProject,
  onOpenHelp,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onOpenHelp?: (tool: string) => void
}) {
  const [cfg, setCfg] = useState<BurpConfig | null>(null)
  const [projects, setProjects] = useState<Project[]>([])
  const [apiKeyInput, setApiKeyInput] = useState('')
  const [testResult, setTestResult] = useState<Record<string, unknown> | null>(null)
  const [logs, setLogs] = useState<Array<{ id: number; detail: string; created_at: string }>>([])
  const [forwardUrl, setForwardUrl] = useState('http://127.0.0.1:8080')
  const [forwardMethod, setForwardMethod] = useState('GET')
  const [scanTaskId, setScanTaskId] = useState('1')
  const [burpHistory, setBurpHistory] = useState<Array<{ id: string; method: string; url: string; status_code: number; created_at: string }>>([])
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')

  const load = async () => {
    try {
      const [c, lg, ps, hist] = await Promise.all([
        api.getBurpConfig(),
        api.getBurpLogs(),
        api.listProjects(),
        api.listBurpHistory(selectedProjectId).catch(() => []),
      ])
      setCfg(c)
      setLogs(lg)
      setProjects(ps)
      setBurpHistory(hist)
      if (!selectedProjectId && ps[0]) onSelectProject(ps[0].id)
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  useEffect(() => {
    load()
  }, [])

  if (!cfg) return <div className="text-xs text-zinc-400">Loading Burp Suite configuration...</div>

  const saveConfig = async (patch: Partial<BurpConfig> & { api_key?: string; clear_api_key?: boolean } = {}) => {
    setErr('')
    setMsg('')
    try {
      const updated = await api.updateBurpConfig({
        enabled: patch.enabled ?? cfg.enabled,
        proxy_host: patch.proxy_host ?? cfg.proxy_host,
        proxy_port: patch.proxy_port ?? cfg.proxy_port,
        rest_api_url: patch.rest_api_url ?? cfg.rest_api_url,
        install_path: patch.install_path ?? cfg.install_path,
        ca_cert_path: patch.ca_cert_path ?? cfg.ca_cert_path,
        route_web_scans: patch.route_web_scans ?? cfg.route_web_scans,
        route_crawlers: patch.route_crawlers ?? cfg.route_crawlers,
        verify_proxy_tls: patch.verify_proxy_tls ?? cfg.verify_proxy_tls,
        api_key: patch.api_key ?? (apiKeyInput || undefined),
        clear_api_key: patch.clear_api_key ?? false,
      })
      setCfg(updated)
      setApiKeyInput('')
      setMsg(updated.enabled ? 'Burp Suite Integration ENABLED.' : 'Burp Suite Integration DISABLED (independent scanners unaffected).')
      await api.getBurpLogs().then(setLogs).catch(() => {})
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Burp Suite Optional Integration</h1>
          <p className="text-xs text-zinc-400">
            Dedicated CyberReconix proxy profile &amp; Pro REST issue correlation. Independently switchable; never alters global Windows OS proxy settings.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => onOpenHelp?.('burpsuite')}
            className="px-3 py-1.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-xs text-cyan-300"
          >
            ? Help &amp; Setup Docs
          </button>
          <button
            onClick={() => saveConfig({ enabled: !cfg.enabled })}
            className={`inline-flex items-center gap-1.5 px-4 py-1.5 rounded text-xs font-semibold transition ${
              cfg.enabled
                ? 'bg-emerald-600 hover:bg-emerald-500 text-black'
                : 'bg-red-950 hover:bg-red-900 border border-red-700 text-red-200'
            }`}
          >
            <Shield className="w-3.5 h-3.5" />
            {cfg.enabled ? 'Burp Enabled (Click to Disable)' : 'Burp Disabled (Click to Enable)'}
          </button>
        </div>
      </div>

      {err && <div className="p-3 rounded border border-red-800 bg-red-950/40 text-red-300 text-xs">{err}</div>}
      {msg && <div className="p-3 rounded border border-emerald-800 bg-emerald-950/30 text-emerald-300 text-xs">{msg}</div>}

      {cfg.capabilities && (
        <div className="p-3.5 rounded-lg bg-[#0A0A0A] border border-zinc-800 text-xs space-y-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-zinc-100">
              Edition Capability Matrix: <span className="text-cyan-300">{cfg.capabilities.edition}</span>
            </span>
            <div className="flex flex-wrap gap-2 text-[11px]">
              <span className={(cfg.capabilities.proxy_supported ?? true) ? 'text-emerald-300' : 'text-zinc-500'}>Proxy Traffic Interception</span>
              <span>&bull;</span>
              <span className={cfg.capabilities.active_scan_supported ? 'text-emerald-300' : 'text-amber-300'}>
                {cfg.capabilities.active_scan_supported ? 'Automated Active REST Scans Supported' : 'Automated REST Active Scan Unavailable in Community Edition'}
              </span>
            </div>
          </div>
          {(cfg.capabilities.notes || (cfg.capabilities.limitations_notice ? [cfg.capabilities.limitations_notice] : [])).map((n, idx) => (
            <div key={idx} className="text-[11px] text-zinc-400">&bull; {n}</div>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between border-b border-zinc-800 pb-3">
            <div>
              <div className="text-sm font-semibold text-zinc-100">Proxy, CA &amp; REST API Settings</div>
              <div className="text-[11px] text-zinc-400 mt-0.5">
                Local Install: {cfg.detected_install?.installed
                  ? `${cfg.detected_install.edition} v${cfg.detected_install.version}`
                  : 'Not detected natively on this runtime host'}
              </div>
            </div>
            <span className={`px-2.5 py-1 rounded border text-[11px] font-semibold ${
              cfg.enabled ? 'bg-emerald-950/60 border-emerald-600 text-emerald-300' : 'bg-[#050505] border-zinc-700 text-zinc-400'
            }`}>
              {cfg.enabled ? 'ENABLED' : 'DISABLED'}
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-zinc-400 mb-1">Burp Proxy Host</label>
              <input
                value={cfg.proxy_host}
                onChange={(e) => setCfg({ ...cfg, proxy_host: e.target.value })}
                className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
              />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Burp Proxy Port</label>
              <input
                type="number"
                value={cfg.proxy_port}
                onChange={(e) => setCfg({ ...cfg, proxy_port: Number(e.target.value) })}
                className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
              />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Burp REST API Endpoint (Loopback Only)</label>
              <input
                value={cfg.rest_api_url}
                onChange={(e) => setCfg({ ...cfg, rest_api_url: e.target.value })}
                className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
              />
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">
                REST API Key {cfg.has_api_key ? `(${cfg.api_key_preview} saved encrypted)` : '(Pro / Montoya API)'}
              </label>
              <div className="flex gap-1.5">
                <input
                  type="password"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  placeholder="Enter API key to store in OS Vault"
                  className="flex-1 p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100"
                />
                {cfg.has_api_key && (
                  <button
                    onClick={() => saveConfig({ clear_api_key: true })}
                    className="px-2.5 rounded bg-red-950/60 border border-red-800 text-red-300"
                    title="Delete encrypted API key"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          </div>

          <div>
            <label className="block text-zinc-400 mb-1">Installed Burp Executable Location</label>
            <input
              value={cfg.install_path}
              onChange={(e) => setCfg({ ...cfg, install_path: e.target.value })}
              placeholder="C:\Users\user\AppData\Local\Programs\BurpSuite\BurpSuite.exe"
              className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-200"
            />
          </div>

          <div>
            <label className="block text-zinc-400 mb-1">Custom Burp CA Certificate (.pem / .der, Optional)</label>
            <input
              value={cfg.ca_cert_path}
              onChange={(e) => setCfg({ ...cfg, ca_cert_path: e.target.value })}
              placeholder="Path to exported PortSwigger CA certificate for TLS verification"
              className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-200"
            />
          </div>

          <div className="flex flex-wrap gap-4 pt-1">
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={cfg.route_web_scans} onChange={(e) => setCfg({ ...cfg, route_web_scans: e.target.checked })} className="accent-cyan-500" />
              Route Web Assessment traffic through Burp when enabled
            </label>
            <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
              <input type="checkbox" checked={cfg.route_crawlers} onChange={(e) => setCfg({ ...cfg, route_crawlers: e.target.checked })} className="accent-cyan-500" />
              Route Katana / PathPlunderer traffic through Burp when enabled
            </label>
          </div>

          <div className="flex flex-wrap gap-2 pt-2">
            <button onClick={() => saveConfig()} className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-black font-semibold">
              <KeyRound className="w-3.5 h-3.5" /> Save Burp Configuration
            </button>
            <button
              onClick={async () => {
                setErr('')
                try {
                  const res = await api.testBurpConnection()
                  setTestResult(res as unknown as Record<string, unknown>)
                  await api.getBurpLogs().then(setLogs).catch(() => {})
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-zinc-100"
            >
              <RefreshCw className="w-3.5 h-3.5 text-cyan-400" /> Test Connection
            </button>
          </div>

          {testResult && (
            <div className="p-3 rounded bg-[#050505] border border-zinc-800 space-y-1.5">
              <div className="flex items-center gap-2 font-semibold">
                {testResult.proxy_reachable ? (
                  <><CheckCircle2 className="w-4 h-4 text-emerald-400" /><span className="text-emerald-300">Proxy Listener Reachable ({String(testResult.proxy_url)})</span></>
                ) : (
                  <><XCircle className="w-4 h-4 text-amber-400" /><span className="text-amber-300">Proxy Listener Offline ({String(testResult.proxy_url)})</span></>
                )}
              </div>
              <div className="text-[11px] text-zinc-400">
                REST API Mode: <strong className="text-zinc-200">{String(testResult.rest_mode)}</strong>
                {Boolean(testResult.rest_error) && <span> — {String(testResult.rest_error)}</span>}
              </div>
            </div>
          )}
        </div>

        <div className="lg:col-span-5 space-y-4">
          <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
            <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-1.5">
              <Send className="w-4 h-4 text-cyan-400" /> Send Authorized Request via Burp &amp; Issue Sync
            </h2>
            <select
              value={selectedProjectId}
              onChange={(e) => onSelectProject(e.target.value)}
              className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
            >
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
            <div className="flex gap-2">
              <select value={forwardMethod} onChange={(e) => setForwardMethod(e.target.value)} className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100 font-mono">
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="OPTIONS">OPTIONS</option>
              </select>
              <input
                value={forwardUrl}
                onChange={(e) => setForwardUrl(e.target.value)}
                placeholder="Authorized URL to send via Burp Proxy"
                className="flex-1 p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                onClick={async () => {
                  setErr('')
                  try {
                    const r = await api.forwardBurpRequest({ project_id: selectedProjectId, url: forwardUrl, method: forwardMethod })
                    setMsg(`Forwarded ${forwardMethod} ${forwardUrl} through ${r.proxy_url} -> HTTP ${r.status_code}`)
                    await Promise.all([api.getBurpLogs().then(setLogs), api.listBurpHistory(selectedProjectId).then(setBurpHistory)]).catch(() => {})
                  } catch (e) {
                    setErr((e as Error).message)
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-black font-semibold"
              >
                <Play className="w-3 h-3" /> Send to Burp Proxy
              </button>
              <button
                disabled={Boolean(cfg.capabilities?.community_mode)}
                onClick={async () => {
                  setErr('')
                  try {
                    const res = await api.startBurpScan({ project_id: selectedProjectId, urls: [forwardUrl] })
                    if (res.task_id) setScanTaskId(res.task_id)
                    setMsg(res.started ? `Started Burp Pro scan task #${res.task_id}` : `Burp scan not started: ${res.detail || 'unavailable'}`)
                  } catch (e) {
                    setErr((e as Error).message)
                  }
                }}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-black font-semibold"
                title={cfg.capabilities?.community_mode ? 'Requires Burp Suite Professional REST API' : 'Start active Burp scan'}
              >
                Start Pro REST Scan
              </button>
              <div className="flex gap-1.5 items-center">
                <input
                  value={scanTaskId}
                  onChange={(e) => setScanTaskId(e.target.value)}
                  className="w-16 p-1.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-200"
                  placeholder="Task ID"
                />
                <button
                  onClick={async () => {
                    setErr('')
                    try {
                      const r = await api.syncBurpIssues({ project_id: selectedProjectId, scan_task_id: scanTaskId })
                      setMsg(`Synced ${r.synced} issue(s) from Burp REST API (scan: ${r.scan_status}).`)
                      await api.getBurpLogs().then(setLogs).catch(() => {})
                    } catch (e) {
                      setErr((e as Error).message)
                    }
                  }}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#101010] border border-zinc-700 text-cyan-300"
                >
                  <Activity className="w-3 h-3" /> Sync Pro REST Issues
                </button>
                <button
                  disabled={Boolean(cfg.capabilities?.community_mode)}
                  onClick={async () => {
                    try {
                      const r = await api.stopBurpScan(scanTaskId)
                      setMsg(r.stopped ? `Stopped Burp task ${scanTaskId}` : `Stop not applied for task ${scanTaskId}`)
                    } catch (e) {
                      setErr((e as Error).message)
                    }
                  }}
                  className="px-2.5 py-1.5 rounded bg-red-900/70 disabled:opacity-40 text-red-200 border border-red-700/60"
                >
                  Stop
                </button>
              </div>
            </div>
          </div>

          {burpHistory.length > 0 && (
            <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2 text-xs">
              <div className="font-semibold text-zinc-200">Persisted Burp HTTP History ({burpHistory.length})</div>
              <div className="max-h-40 overflow-auto divide-y divide-zinc-800 font-mono text-[11px]">
                {burpHistory.slice(0, 15).map((h) => (
                  <div key={h.id} className="py-1.5 flex items-center justify-between gap-2">
                    <span className="truncate text-zinc-300"><strong className="text-cyan-300">{h.method}</strong> {h.url}</span>
                    <span className="text-emerald-400 shrink-0">HTTP {h.status_code}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2 text-xs">
            <div className="font-semibold text-zinc-200 flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-cyan-400" /> Burp Integration Logs
            </div>
            <div className="bg-[#050505] border border-zinc-800 rounded p-2.5 max-h-60 overflow-auto space-y-1 font-mono text-[11px]">
              {logs.length === 0 ? (
                <div className="text-zinc-500">No Burp integration events recorded yet.</div>
              ) : (
                logs.map((lg) => (
                  <div key={lg.id} className="text-zinc-300">
                    <span className="text-zinc-600">[{lg.created_at.slice(11, 19)}]</span> {lg.detail}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
