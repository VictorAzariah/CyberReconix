import { useEffect, useState } from 'react'
import { AlertTriangle, Building2, Cloud, Globe, Lock, Network, Play, Server, Upload } from 'lucide-react'
import { api } from '../api/client'
import type { Project } from '../types'

type ScanTab = 'mode1' | 'mode2' | 'mode3' | 'subdomain' | 'cloud' | 'enterprise' | 'auth_posture'

export function NewScanPage({
  selectedProjectId,
  onSelectProject,
  onLaunched,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onLaunched: () => void
}) {
  const [projects, setProjects] = useState<Project[]>([])
  const [tab, setTab] = useState<ScanTab>('mode1')
  const [err, setErr] = useState('')
  const [info, setInfo] = useState('')

  // Mode 1 state
  const [ipsInput, setIpsInput] = useState('')
  const [ipValidation, setIpValidation] = useState<Record<string, unknown> | null>(null)
  const [confirmInvalidIp, setConfirmInvalidIp] = useState(false)
  const [ratePps, setRatePps] = useState(10)
  const [ackElevatedRate, setAckElevatedRate] = useState(false)
  const [runUdp, setRunUdp] = useState(true)

  // Mode 2 state
  const [portsInput, setPortsInput] = useState('')
  const [portValidation, setPortValidation] = useState<Record<string, unknown> | null>(null)
  const [confirmInvalidPort, setConfirmInvalidPort] = useState(false)

  // Mode 3 state
  const [urlsInput, setUrlsInput] = useState('')
  const [urlValidation, setUrlValidation] = useState<Record<string, unknown> | null>(null)
  const [confirmInvalidUrl, setConfirmInvalidUrl] = useState(false)
  const [dirToolPref, setDirToolPref] = useState('auto')
  const [customWordlist, setCustomWordlist] = useState('')

  // Advanced states
  const [subDomain, setSubDomain] = useState('')
  const [cloudDomains, setCloudDomains] = useState('')
  const [cloudStorageUrls, setCloudStorageUrls] = useState('')
  const [trivyTargets, setTrivyTargets] = useState('')
  const [trivyType, setTrivyType] = useState<'fs' | 'image' | 'config'>('fs')
  const [entPrimary, setEntPrimary] = useState('')
  const [entCompany, setEntCompany] = useState('')
  const [entExtra, setEntExtra] = useState('')
  const [authUrls, setAuthUrls] = useState('')
  const [authApproval, setAuthApproval] = useState(false)

  useEffect(() => {
    api.listProjects().then((list) => {
      setProjects(list)
      if (!selectedProjectId && list[0]) onSelectProject(list[0].id)
    })
  }, [])

  const readFileText = (file: File | undefined, setter: (v: string) => void) => {
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => setter(String(reader.result || ''))
    reader.readAsText(file)
  }

  const downloadJson = (obj: unknown, filename: string) => {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleValidateIps = async () => {
    setErr('')
    try {
      const res = await api.validateIps(selectedProjectId, ipsInput)
      setIpValidation(res)
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  const handleLaunchMode1 = async () => {
    setErr('')
    setInfo('')
    try {
      const res = await api.launchMode1({
        project_id: selectedProjectId,
        raw_ips: ipsInput,
        confirm_ignore_invalid: confirmInvalidIp,
        rate_pps: ratePps,
        acknowledge_elevated_rate: ackElevatedRate,
        run_udp: runUdp,
        custom_wordlist: customWordlist || null,
      })
      setInfo(`Mode 1 queued (${res.task_ids.length} task(s)).`)
      onLaunched()
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  const handleValidatePorts = async () => {
    setErr('')
    try {
      const res = await api.validatePorts(selectedProjectId, portsInput)
      setPortValidation(res)
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  const handleLaunchMode2 = async () => {
    setErr('')
    try {
      const res = await api.launchMode2({
        project_id: selectedProjectId,
        raw_records: portsInput,
        confirm_ignore_invalid: confirmInvalidPort,
        custom_wordlist: customWordlist || null,
      })
      setInfo(`Mode 2 queued (${res.task_ids.length} task(s)).`)
      onLaunched()
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  const handleValidateUrls = async () => {
    setErr('')
    try {
      const res = await api.validateUrls(selectedProjectId, urlsInput)
      setUrlValidation(res)
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  const handleLaunchMode3 = async () => {
    setErr('')
    try {
      const res = await api.launchMode3({
        project_id: selectedProjectId,
        raw_urls: urlsInput,
        confirm_ignore_invalid: confirmInvalidUrl,
        dir_tool_preference: dirToolPref,
        custom_wordlist: customWordlist || null,
      })
      setInfo(`Mode 3 queued (${res.task_ids.length} task(s)).`)
      onLaunched()
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  const tabs: Array<{ id: ScanTab; label: string; icon: typeof Server }> = [
    { id: 'mode1', label: 'Mode 1: IP List', icon: Server },
    { id: 'mode2', label: 'Mode 2: Port Results', icon: Network },
    { id: 'mode3', label: 'Mode 3: Web App', icon: Globe },
    { id: 'subdomain', label: 'Subdomain & Dir', icon: Network },
    { id: 'cloud', label: 'Cloud & Trivy', icon: Cloud },
    { id: 'enterprise', label: 'Enterprise Intel', icon: Building2 },
    { id: 'auth_posture', label: 'Auth Posture', icon: Lock },
  ]

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Launch Security Assessment</h1>
          <p className="text-xs text-slate-400">Select an authorized project and entry mode. All active operations pass through deterministic scope validation and rate limits.</p>
        </div>
        <div className="flex items-center gap-2">
          <label className="text-xs text-slate-400">Active Project:</label>
          <select
            value={selectedProjectId}
            onChange={(e) => onSelectProject(e.target.value)}
            className="px-3 py-1.5 rounded bg-[#0b1222] border border-slate-700 text-xs text-slate-100"
          >
            <option value="">Select project...</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
        </div>
      </div>

      {/* Mode Selector Tabs */}
      <div className="flex flex-wrap gap-2">
        {tabs.map((t) => {
          const Icon = t.icon
          const active = tab === t.id
          return (
            <button
              key={t.id}
              onClick={() => {
                setTab(t.id)
                setErr('')
                setInfo('')
              }}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-md text-xs font-medium border transition ${
                active ? 'bg-sky-950/60 border-sky-500 text-sky-200' : 'bg-[#0b1222] border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {t.label}
            </button>
          )
        })}
      </div>

      {err && <div className="p-3 rounded border border-red-800 bg-red-950/40 text-red-300 text-xs">{err}</div>}
      {info && <div className="p-3 rounded border border-emerald-800 bg-emerald-950/40 text-emerald-300 text-xs">{info}</div>}

      {/* MODE 1 */}
      {tab === 'mode1' && (
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Mode 1: Authorized IP Address List</h2>
              <p className="text-xs text-slate-400">Phases: Full conservative TCP port enum → Important UDP ports → Safe -sV -sC → Web detection across all open ports → Web/TLS/Safe Nuclei/Directory discovery.</p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs cursor-pointer text-slate-200">
              <Upload className="w-3.5 h-3.5" /> Upload TXT
              <input type="file" accept=".txt" className="hidden" onChange={(e) => readFileText(e.target.files?.[0], setIpsInput)} />
            </label>
          </div>
          <textarea
            rows={5}
            value={ipsInput}
            onChange={(e) => setIpsInput(e.target.value)}
            placeholder={'192.0.2.10\n192.0.2.20'}
            className="w-full p-3 rounded bg-[#070c18] border border-slate-700 text-xs font-mono text-slate-100"
          />

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Nmap Rate Profile (pps): {ratePps}</label>
              <input type="range" min={1} max={50} value={ratePps} onChange={(e) => setRatePps(Number(e.target.value))} className="w-full" />
              {ratePps > 15 && (
                <label className="mt-1 flex items-start gap-1.5 text-amber-300">
                  <input type="checkbox" checked={ackElevatedRate} onChange={(e) => setAckElevatedRate(e.target.checked)} />
                  <span>Acknowledge elevated packet rate (&gt;15 pps) on target network.</span>
                </label>
              )}
            </div>
            <div className="flex items-center gap-2">
              <input type="checkbox" checked={runUdp} onChange={(e) => setRunUdp(e.target.checked)} id="udp-chk" />
              <label htmlFor="udp-chk" className="text-slate-300">Include important UDP ports (DNS, NTP, SNMP, SSDP, mDNS)</label>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Custom Wordlist Path (optional)</label>
              <input value={customWordlist} onChange={(e) => setCustomWordlist(e.target.value)} placeholder="Defaults to common.txt / safe fallback" className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100" />
            </div>
          </div>

          <div className="flex flex-wrap gap-2">
            <button onClick={handleValidateIps} className="px-3.5 py-2 rounded bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-100">
              Validate Targets
            </button>
            {ipValidation && (
              <button onClick={() => downloadJson(ipValidation, 'ip_validation.json')} className="px-3.5 py-2 rounded bg-slate-800 hover:bg-slate-700 text-xs font-medium text-sky-300">
                Download Validation JSON
              </button>
            )}
            <button onClick={handleLaunchMode1} disabled={!selectedProjectId} className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-xs font-semibold text-white">
              <Play className="w-3.5 h-3.5" /> Start Mode 1 Assessment
            </button>
          </div>

          {ipValidation && (
            <div className="bg-[#070c18] border border-slate-800 rounded p-3 text-xs space-y-2">
              <div className="flex flex-wrap gap-4">
                <span className="text-emerald-400">Valid: {(ipValidation.valid_ips as string[]).length} (IPv4: {String(ipValidation.ipv4_count)}, IPv6: {String(ipValidation.ipv6_count)})</span>
                <span className="text-amber-400">Duplicates: {(ipValidation.duplicates as string[]).length}</span>
                <span className="text-red-400">Invalid: {(ipValidation.invalid_entries as unknown[]).length}</span>
                <span className="text-orange-400">Out of Scope: {(ipValidation.out_of_scope as unknown[]).length}</span>
              </div>
              {Boolean(ipValidation.requires_confirmation) && (
                <label className="flex items-center gap-2 text-amber-300">
                  <input type="checkbox" checked={confirmInvalidIp} onChange={(e) => setConfirmInvalidIp(e.target.checked)} />
                  Ignore invalid/out-of-scope entries and proceed only with validated in-scope IPs.
                </label>
              )}
              <pre className="text-[11px] text-slate-300 max-h-40 overflow-auto">{JSON.stringify(ipValidation, null, 2)}</pre>
            </div>
          )}
        </div>
      )}

      {/* MODE 2 */}
      {tab === 'mode2' && (
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Mode 2: Existing Port Enumeration Follow-up</h2>
              <p className="text-xs text-slate-400">Supply manual Nmap results as <code className="text-sky-300">IP|port1,port2</code> or CSV to run service ID, web/TLS detection, safe Nuclei, and directory discovery without repeating full port scans.</p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs cursor-pointer text-slate-200">
              <Upload className="w-3.5 h-3.5" /> Upload TXT/CSV
              <input type="file" accept=".txt,.csv" className="hidden" onChange={(e) => readFileText(e.target.files?.[0], setPortsInput)} />
            </label>
          </div>
          <textarea
            rows={5}
            value={portsInput}
            onChange={(e) => setPortsInput(e.target.value)}
            placeholder={'192.0.2.10|80,443,8080\n192.0.2.20|22,3306'}
            className="w-full p-3 rounded bg-[#070c18] border border-slate-700 text-xs font-mono text-slate-100"
          />
          <div className="flex flex-wrap gap-2">
            <button onClick={handleValidatePorts} className="px-3.5 py-2 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-100">
              Validate Port Records
            </button>
            <button onClick={handleLaunchMode2} disabled={!selectedProjectId} className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-xs font-semibold text-white">
              <Play className="w-3.5 h-3.5" /> Start Mode 2 Assessment
            </button>
          </div>
          {portValidation && (
            <div className="bg-[#070c18] border border-slate-800 rounded p-3 text-xs space-y-2">
              {Boolean(portValidation.requires_confirmation) && (
                <label className="flex items-center gap-2 text-amber-300">
                  <input type="checkbox" checked={confirmInvalidPort} onChange={(e) => setConfirmInvalidPort(e.target.checked)} />
                  Confirm skipping invalid/out-of-scope lines.
                </label>
              )}
              <pre className="text-[11px] text-slate-300 max-h-40 overflow-auto">{JSON.stringify(portValidation, null, 2)}</pre>
            </div>
          )}
        </div>
      )}

      {/* MODE 3 */}
      {tab === 'mode3' && (
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-100">Mode 3: Web Application Assessment</h2>
          <p className="text-xs text-slate-400">Checks TLS certificates, HTTP security headers, CORS, cookie flags, technologies, robots.txt/sitemap/security.txt, safe Nuclei templates, and rate-limited directory discovery.</p>
          <textarea
            rows={4}
            value={urlsInput}
            onChange={(e) => setUrlsInput(e.target.value)}
            placeholder={'http://127.0.0.1:9000\nhttps://app.example.local'}
            className="w-full p-3 rounded bg-[#070c18] border border-slate-700 text-xs font-mono text-slate-100"
          />
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Directory Discovery Tool Order</label>
              <select value={dirToolPref} onChange={(e) => setDirToolPref(e.target.value)} className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100">
                <option value="auto">Auto (PathPlunderer → Gobuster → Feroxbuster → Built-in Safe)</option>
                <option value="pathplunderer">PathPlunderer (-m dir safe flags)</option>
                <option value="gobuster">Gobuster</option>
                <option value="feroxbuster">Feroxbuster</option>
                <option value="builtin">Built-in Rate-Governed Checker</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Custom Wordlist Path (optional)</label>
              <input value={customWordlist} onChange={(e) => setCustomWordlist(e.target.value)} placeholder="Defaults to common.txt / common_paths_safe.txt" className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100" />
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <button onClick={handleValidateUrls} className="px-3.5 py-2 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-100">
              Validate URLs & Scope
            </button>
            <button onClick={handleLaunchMode3} disabled={!selectedProjectId} className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-xs font-semibold text-white">
              <Play className="w-3.5 h-3.5" /> Start Mode 3 Assessment
            </button>
          </div>
          {urlValidation && (
            <div className="bg-[#070c18] border border-slate-800 rounded p-3 text-xs space-y-2">
              {Boolean(urlValidation.requires_confirmation) && (
                <label className="flex items-center gap-2 text-amber-300">
                  <input type="checkbox" checked={confirmInvalidUrl} onChange={(e) => setConfirmInvalidUrl(e.target.checked)} />
                  Confirm proceeding with validated in-scope URLs only.
                </label>
              )}
              <pre className="text-[11px] text-slate-300 max-h-40 overflow-auto">{JSON.stringify(urlValidation, null, 2)}</pre>
            </div>
          )}
        </div>
      )}

      {/* SUBDOMAIN */}
      {tab === 'subdomain' && (
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <h2 className="text-sm font-semibold text-slate-100">Subdomain & DNS Intelligence</h2>
          <p className="text-slate-400">Uses passive Certificate Transparency (crt.sh), DNS records, wildcard DNS detection, CNAME dangling checks, and optional passive EndpointGalaxy enrichment.</p>
          <input value={subDomain} onChange={(e) => setSubDomain(e.target.value)} placeholder="example.com" className="w-full p-2.5 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100" />
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchSubdomain({ project_id: selectedProjectId, domain: subDomain })
                setInfo('Subdomain intelligence task queued.')
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white"
          >
            <Play className="w-3.5 h-3.5" /> Run Passive Subdomain Discovery
          </button>
        </div>
      )}

      {/* CLOUD */}
      {tab === 'cloud' && (
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <h2 className="text-sm font-semibold text-slate-100">Cloud & Container Security Assessment</h2>
          <p className="text-slate-400">Performs AWS/Azure/GCP DNS CNAME correlation, strictly metadata-only checks on explicitly scoped storage URLs (no object downloads or third-party bucket brute-forcing), and Trivy container/IaC scanning.</p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-slate-400 mb-1">Domains for Cloud CNAME Check (comma/line separated)</label>
              <textarea rows={2} value={cloudDomains} onChange={(e) => setCloudDomains(e.target.value)} className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Explicitly Scoped Cloud Storage URLs (metadata-only HEAD)</label>
              <textarea rows={2} value={cloudStorageUrls} onChange={(e) => setCloudStorageUrls(e.target.value)} className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100" />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Trivy Target Type</label>
              <select value={trivyType} onChange={(e) => setTrivyType(e.target.value as 'fs' | 'image' | 'config')} className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100">
                <option value="fs">Local Filesystem / Repository (fs)</option>
                <option value="config">IaC / Dockerfile Config (config)</option>
                <option value="image">Container Image (image)</option>
              </select>
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Local Trivy Target Paths / Image Tags</label>
              <input value={trivyTargets} onChange={(e) => setTrivyTargets(e.target.value)} placeholder="e.g. C:\path\to\repo" className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100" />
            </div>
          </div>
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchCloud({
                  project_id: selectedProjectId,
                  domains: cloudDomains.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
                  scoped_storage_urls: cloudStorageUrls.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
                  local_trivy_targets: trivyTargets.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
                  trivy_target_type: trivyType,
                })
                setInfo('Cloud security assessment queued.')
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white"
          >
            <Play className="w-3.5 h-3.5" /> Start Cloud Assessment
          </button>
        </div>
      )}

      {/* ENTERPRISE */}
      {tab === 'enterprise' && (
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <h2 className="text-sm font-semibold text-slate-100">Enterprise Attack Surface Intelligence</h2>
          <p className="text-slate-400">Builds a passive company attack surface inventory and relationship graph. Newly discovered infrastructure is placed in the Review Queue as <code className="text-amber-300">unverified</code> before any active scanning is permitted.</p>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input value={entPrimary} onChange={(e) => setEntPrimary(e.target.value)} placeholder="Primary domain (required)" className="p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100" />
            <input value={entCompany} onChange={(e) => setEntCompany(e.target.value)} placeholder="Company name (optional)" className="p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100" />
            <input value={entExtra} onChange={(e) => setEntExtra(e.target.value)} placeholder="Additional domains (comma separated)" className="p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100" />
          </div>
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchEnterprise({
                  project_id: selectedProjectId,
                  primary_domain: entPrimary,
                  company_name: entCompany,
                  additional_domains: entExtra.split(',').map((s) => s.trim()).filter(Boolean),
                })
                setInfo('Enterprise passive intelligence task queued.')
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white"
          >
            <Play className="w-3.5 h-3.5" /> Run Passive Enterprise Mapping
          </button>
        </div>
      )}

      {/* AUTH POSTURE */}
      {tab === 'auth_posture' && (
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-5 space-y-4 text-xs">
          <div className="p-3 rounded border border-amber-800/70 bg-amber-950/30 text-amber-200 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
            <div>
              <strong>Safety Policy Active:</strong> Automated credential brute-forcing (Hydra, Medusa, and XML-RPC password guessing) is disabled and not executed by AegisScope. This module runs only non-intrusive authentication configuration checks (XML-RPC endpoint exposure, cleartext Basic auth, login form TLS, and session cookie hardening).
            </div>
          </div>
          <textarea
            rows={3}
            value={authUrls}
            onChange={(e) => setAuthUrls(e.target.value)}
            placeholder="http://127.0.0.1:9000"
            className="w-full p-2.5 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100"
          />
          <label className="flex items-center gap-2 text-slate-300">
            <input type="checkbox" checked={authApproval} onChange={(e) => setAuthApproval(e.target.checked)} />
            I explicitly approve running defensive authentication configuration checks against these scoped endpoints.
          </label>
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchAuthPosture({
                  project_id: selectedProjectId,
                  target_urls: authUrls.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
                  explicit_approval: authApproval,
                })
                setInfo('Authentication posture audit queued.')
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white"
          >
            <Play className="w-3.5 h-3.5" /> Run Auth Posture Check
          </button>
        </div>
      )}
    </div>
  )
}
