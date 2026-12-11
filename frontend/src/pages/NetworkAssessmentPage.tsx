import { useState } from 'react'
import { Download, Network, Play, Server, ShieldAlert, Upload } from 'lucide-react'
import { api } from '../api/client'
import { CommandPreviewPanel, PreScanChecklistPanel, ProjectProfileToolbar } from '../components/AssessmentWidgets'

export function NetworkAssessmentPage({
  selectedProjectId,
  onSelectProject,
  onLaunched,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onLaunched: () => void
}) {
  const [subTab, setSubTab] = useState<'mode1' | 'mode2' | 'network_audit'>('mode1')
  const [showChecklist, setShowChecklist] = useState(true)
  const [err, setErr] = useState('')

  // Mode 1
  const [ipsInput, setIpsInput] = useState('')
  const [ipValidation, setIpValidation] = useState<Record<string, unknown> | null>(null)
  const [confirmInvalidIp, setConfirmInvalidIp] = useState(false)
  const [nmapProfile, setNmapProfile] = useState<'default_ports' | 'all_ports'>('default_ports')
  const [ratePps, setRatePps] = useState(10)
  const [ackElevatedRate, setAckElevatedRate] = useState(false)
  const [runUdp, setRunUdp] = useState(true)

  // Mode 2
  const [portsInput, setPortsInput] = useState('')
  const [portValidation, setPortValidation] = useState<Record<string, unknown> | null>(null)
  const [confirmInvalidPort, setConfirmInvalidPort] = useState(false)

  // Network Audit
  const [netTargets, setNetTargets] = useState('')
  const [netPorts, setNetPorts] = useState('21,22,80,111,139,161,389,443,445,2049,8080,8443')
  const [snmpComm, setSnmpComm] = useState('')

  const readFileText = (file: File | undefined, setter: (v: string) => void) => {
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => setter(String(reader.result || ''))
    reader.readAsText(file)
  }

  const downloadValidationJson = (data: Record<string, unknown>, name: string) => {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = name
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Network &amp; Port Assessment</h1>
          <p className="text-xs text-zinc-400">
            Scope-validated IP enumeration (Nmap Profiles A &amp; B), existing port imports, and non-destructive service posture checks.
          </p>
        </div>
        <ProjectProfileToolbar
          selectedProjectId={selectedProjectId}
          onSelectProject={onSelectProject}
          onProfileSelected={(p) => {
            if (p.profile_type === 'full') setNmapProfile('all_ports')
            if (p.profile_type === 'network') setSubTab('network_audit')
          }}
          showChecklist={showChecklist}
          onToggleChecklist={() => setShowChecklist(!showChecklist)}
        />
      </div>

      <PreScanChecklistPanel show={showChecklist} filterIds={['nmap_tcp', 'network_misconfig', 'web_tls_assessor']} />

      <div className="flex flex-wrap gap-2">
        {[
          { id: 'mode1' as const, label: 'Mode 1: IP Address List', icon: Server },
          { id: 'mode2' as const, label: 'Mode 2: Existing Port List', icon: Network },
          { id: 'network_audit' as const, label: 'Service Misconfiguration Audit', icon: ShieldAlert },
        ].map((t) => {
          const Icon = t.icon
          return (
            <button
              key={t.id}
              onClick={() => {
                setSubTab(t.id)
                setErr('')
              }}
              className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded text-xs font-medium border transition ${
                subTab === t.id
                  ? 'bg-cyan-950/50 border-cyan-500 text-cyan-300'
                  : 'bg-[#0A0A0A] border-zinc-800 text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" /> {t.label}
            </button>
          )
        })}
      </div>

      {err && <div className="p-3 rounded border border-red-700/70 bg-red-950/50 text-red-300 text-xs">{err}</div>}

      {subTab === 'mode1' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Mode 1: Authorized IP List (Nmap Profiles A &amp; B)</h2>
              <p className="text-zinc-400">
                Validates IPv4/IPv6 + duplicates + scope, then runs conservative TCP discovery, optional UDP ports, -sV -sC, and web detection.
              </p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 cursor-pointer text-zinc-200">
              <Upload className="w-3.5 h-3.5 text-cyan-400" /> Upload TXT
              <input type="file" accept=".txt" className="hidden" onChange={(e) => readFileText(e.target.files?.[0], setIpsInput)} />
            </label>
          </div>
          <textarea
            rows={4}
            value={ipsInput}
            onChange={(e) => setIpsInput(e.target.value)}
            placeholder={'127.0.0.1\n192.0.2.10'}
            className="w-full p-3 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100 focus:border-cyan-500 outline-none"
          />
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-zinc-400 mb-1">Nmap Port Profile</label>
              <select
                value={nmapProfile}
                onChange={(e) => setNmapProfile(e.target.value as 'default_ports' | 'all_ports')}
                className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
              >
                <option value="default_ports">Profile A: Default Top 1000 TCP</option>
                <option value="all_ports">Profile B: Full All Ports (-p-)</option>
              </select>
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Nmap Rate Limit (pps): {ratePps}</label>
              <input
                type="range"
                min={2}
                max={40}
                value={ratePps}
                onChange={(e) => setRatePps(Number(e.target.value))}
                className="w-full accent-cyan-500"
              />
              {ratePps > 15 && (
                <label className="flex items-center gap-1.5 text-amber-300 mt-1">
                  <input type="checkbox" checked={ackElevatedRate} onChange={(e) => setAckElevatedRate(e.target.checked)} />
                  Acknowledge elevated packet rate (&gt;15 pps)
                </label>
              )}
            </div>
            <div className="flex items-end pb-1">
              <label className="flex items-center gap-2 text-zinc-200 cursor-pointer">
                <input type="checkbox" checked={runUdp} onChange={(e) => setRunUdp(e.target.checked)} className="accent-cyan-500" />
                Include conservative important UDP ports
              </label>
            </div>
          </div>

          {ipValidation && (
            <div className="p-3 rounded bg-[#050505] border border-zinc-800 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-emerald-400 font-semibold">Valid Targets: {JSON.stringify(ipValidation.valid_ips)}</span>
                <button
                  onClick={() => downloadValidationJson(ipValidation, 'ip_validation.json')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-800 text-zinc-300"
                >
                  <Download className="w-3 h-3" /> Export Validation JSON
                </button>
              </div>
              {Boolean(ipValidation.requires_confirmation) && (
                <div className="space-y-1 text-amber-300">
                  <div>Invalid / Rejected Entries: {JSON.stringify(ipValidation.invalid_entries)}</div>
                  <div>Out-of-Scope Entries: {JSON.stringify(ipValidation.out_of_scope)}</div>
                  <label className="flex items-center gap-2">
                    <input type="checkbox" checked={confirmInvalidIp} onChange={(e) => setConfirmInvalidIp(e.target.checked)} />
                    Confirm running strictly against validated in-scope IP addresses only
                  </label>
                </div>
              )}
            </div>
          )}

          <div className="flex gap-2">
            <button
              onClick={async () => {
                setErr('')
                try {
                  setIpValidation(await api.validateIps(selectedProjectId, ipsInput))
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-zinc-200"
            >
              Validate Input
            </button>
            <button
              onClick={async () => {
                setErr('')
                try {
                  await api.launchMode1({
                    project_id: selectedProjectId,
                    raw_ips: ipsInput,
                    confirm_ignore_invalid: confirmInvalidIp,
                    nmap_profile: nmapProfile,
                    rate_pps: ratePps,
                    acknowledge_elevated_rate: ackElevatedRate,
                    run_udp: runUdp,
                  })
                  onLaunched()
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
            >
              <Play className="w-3.5 h-3.5" /> Start Network Scan
            </button>
          </div>
        </div>
      )}

      {subTab === 'mode2' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">Mode 2: Existing Port Enumeration Results (`IP|port1,port2`)</h2>
              <p className="text-zinc-400">Imports manual Nmap outputs to run service detection, non-standard port audits, and web discovery.</p>
            </div>
            <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#101010] border border-zinc-800 cursor-pointer text-zinc-200">
              <Upload className="w-3.5 h-3.5 text-cyan-400" /> Upload TXT/CSV
              <input type="file" accept=".txt,.csv" className="hidden" onChange={(e) => readFileText(e.target.files?.[0], setPortsInput)} />
            </label>
          </div>
          <textarea
            rows={4}
            value={portsInput}
            onChange={(e) => setPortsInput(e.target.value)}
            placeholder={'127.0.0.1|8080,8443\n192.0.2.10|22,80,443,445'}
            className="w-full p-3 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
          />
          {portValidation && (
            <div className="p-3 rounded bg-[#050505] border border-zinc-800 space-y-1">
              <div className="text-emerald-400">Valid Records: {JSON.stringify(portValidation.valid_records)}</div>
              {Boolean(portValidation.requires_confirmation) && (
                <label className="flex items-center gap-2 text-amber-300 mt-1">
                  <input type="checkbox" checked={confirmInvalidPort} onChange={(e) => setConfirmInvalidPort(e.target.checked)} />
                  Confirm ignoring invalid/out-of-scope records ({JSON.stringify(portValidation.invalid_records)})
                </label>
              )}
            </div>
          )}
          <div className="flex gap-2">
            <button
              onClick={async () => {
                setErr('')
                try {
                  setPortValidation(await api.validatePorts(selectedProjectId, portsInput))
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-700 text-zinc-200"
            >
              Validate Port List
            </button>
            <button
              onClick={async () => {
                setErr('')
                try {
                  await api.launchMode2({
                    project_id: selectedProjectId,
                    raw_records: portsInput,
                    confirm_ignore_invalid: confirmInvalidPort,
                  })
                  onLaunched()
                } catch (e) {
                  setErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
            >
              <Play className="w-3.5 h-3.5" /> Start Port Follow-Up
            </button>
          </div>
        </div>
      )}

      {subTab === 'network_audit' && (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
          <h2 className="text-sm font-semibold text-zinc-100">Network Service Misconfiguration Assessment</h2>
          <p className="text-zinc-400">
            Non-destructive checks across arbitrary/non-standard ports: SSH KEX/ciphers, SMB dialect/signing, LDAP anonymous bind, FTP anonymous/TLS, NFS exports, and explicit SNMP strings (no guessing).
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-zinc-400 mb-1">Authorized IPs / Hosts</label>
              <textarea
                rows={3}
                value={netTargets}
                onChange={(e) => setNetTargets(e.target.value)}
                placeholder={'127.0.0.1\n192.0.2.10'}
                className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
              />
            </div>
            <div className="space-y-3">
              <div>
                <label className="block text-zinc-400 mb-1">Ports to Audit</label>
                <input value={netPorts} onChange={(e) => setNetPorts(e.target.value)} className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
              </div>
              <div>
                <label className="block text-zinc-400 mb-1">Explicit Authorized SNMP Strings (Optional — Never Guessed)</label>
                <input value={snmpComm} onChange={(e) => setSnmpComm(e.target.value)} placeholder="Comma-separated authorized strings" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
              </div>
            </div>
          </div>
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchNetworkAudit({
                  project_id: selectedProjectId,
                  targets: netTargets.split(/[\s,]+/).filter(Boolean),
                  ports: netPorts.split(',').map((s) => Number(s.trim())).filter(Boolean),
                  explicit_snmp_communities: snmpComm.split(',').map((s) => s.trim()).filter(Boolean),
                })
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
          >
            <Play className="w-3.5 h-3.5" /> Run Network Misconfiguration Audit
          </button>
        </div>
      )}

      <CommandPreviewPanel selectedProjectId={selectedProjectId} defaultTool="nmap" defaultTarget="127.0.0.1" />
    </div>
  )
}
