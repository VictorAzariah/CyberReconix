import { useEffect, useState } from 'react'
import { Building2, Check, HelpCircle, Network, Play, XCircle } from 'lucide-react'
import { api } from '../api/client'
import { AssetGraph } from '../components/AssetGraph'
import { CommandPreviewPanel, PreScanChecklistPanel, ProjectProfileToolbar } from '../components/AssessmentWidgets'
import { VerificationBadge } from '../components/Badges'
import type { Asset } from '../types'

export function RedTeamPage({
  selectedProjectId,
  onSelectProject,
  onLaunched,
  onOpenHelp,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onLaunched: () => void
  onOpenHelp?: (tool: string) => void
}) {
  const [showChecklist, setShowChecklist] = useState(false)
  const [rtPrimary, setRtPrimary] = useState('')
  const [rtCompany, setRtCompany] = useState('')
  const [rtExtra, setRtExtra] = useState('')
  const [rtActiveApprove, setRtActiveApprove] = useState(false)
  const [rtNetAudit, setRtNetAudit] = useState(false)
  const [rtWebAudit, setRtWebAudit] = useState(false)

  const [subDomain, setSubDomain] = useState('')
  const [subActiveWl, setSubActiveWl] = useState(false)
  const [subApproval, setSubApproval] = useState(false)

  const [unverified, setUnverified] = useState<Asset[]>([])
  const [graph, setGraph] = useState<{
    nodes: Array<{ id: string; label: string; type: string; verification_status: string; severity?: string }>
    edges: Array<{ id: string; source: string; target: string; relation: string }>
  }>({ nodes: [], edges: [] })
  const [err, setErr] = useState('')

  const loadReconSurface = async () => {
    if (!selectedProjectId) return
    try {
      const [g, uv] = await Promise.all([
        api.getAssetGraph(selectedProjectId),
        api.listAssets({ project_id: selectedProjectId, verification_status: 'unverified' }),
      ])
      setGraph(g)
      setUnverified(uv)
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    loadReconSurface()
  }, [selectedProjectId])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Red Team Reconnaissance &amp; Attack Surface Intel</h1>
          <p className="text-xs text-zinc-400">
            9-Stage external attack surface inventory powered by bundled EndpointGalaxy v4.2.0, passive CT logs, cloud CNAME correlation, and strict asset review gating.
          </p>
        </div>
        <ProjectProfileToolbar
          selectedProjectId={selectedProjectId}
          onSelectProject={onSelectProject}
          showChecklist={showChecklist}
          onToggleChecklist={() => setShowChecklist(!showChecklist)}
        />
      </div>

      <PreScanChecklistPanel show={showChecklist} filterIds={['endpoint_galaxy_passive', 'subdomain_wordlist']} onOpenHelp={onOpenHelp} />

      {err && <div className="p-3 rounded border border-red-700/70 bg-red-950/50 text-red-300 text-xs">{err}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Building2 className="w-4 h-4 text-violet-400" />
              <h2 className="text-sm font-semibold text-zinc-100">9-Stage Red Team Organizational Workflow</h2>
            </div>
            {onOpenHelp && (
              <div className="flex flex-wrap gap-1.5">
                {[
                  { id: 'endpoint_galaxy', label: 'EndpointGalaxy' },
                  { id: 'subfinder', label: 'Subfinder' },
                  { id: 'dnsx', label: 'dnsx' },
                  { id: 'amass', label: 'Amass' },
                  { id: 'pathplunderer', label: 'PathPlunderer' },
                ].map((t) => (
                  <button
                    key={t.id}
                    type="button"
                    onClick={() => onOpenHelp(t.id)}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#101010] border border-zinc-800 hover:border-cyan-600/60 text-zinc-300 hover:text-cyan-300"
                  >
                    <HelpCircle className="w-3 h-3" /> {t.label}
                  </button>
                ))}
              </div>
            )}
          </div>
          <p className="text-zinc-400">
            Scope Confirmation → Passive Discovery &amp; EndpointGalaxy → Active Approval Gate → Asset Correlation → Service Discovery → Audits → Consolidated Findings.
          </p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            <input value={rtPrimary} onChange={(e) => setRtPrimary(e.target.value)} placeholder="Primary company domain (e.g. lab.local)" className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
            <input value={rtCompany} onChange={(e) => setRtCompany(e.target.value)} placeholder="Organization name" className="p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100" />
          </div>
          <input value={rtExtra} onChange={(e) => setRtExtra(e.target.value)} placeholder="Additional authorized domains (comma-separated)" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          <div className="space-y-1.5">
            <label className="flex items-center gap-2 text-amber-300">
              <input type="checkbox" checked={rtActiveApprove} onChange={(e) => setRtActiveApprove(e.target.checked)} className="accent-violet-500" />
              Stage 3 Approval: Enable active follow-up scans strictly for explicitly verified in-scope targets
            </label>
            <label className="flex items-center gap-2 text-zinc-300">
              <input type="checkbox" checked={rtNetAudit} onChange={(e) => setRtNetAudit(e.target.checked)} className="accent-cyan-500" />
              Include non-destructive network service checks on in-scope IPs
            </label>
            <label className="flex items-center gap-2 text-zinc-300">
              <input type="checkbox" checked={rtWebAudit} onChange={(e) => setRtWebAudit(e.target.checked)} className="accent-cyan-500" />
              Include Web &amp; PathPlunderer audit on in-scope domains
            </label>
          </div>
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchRedTeam({
                  project_id: selectedProjectId,
                  primary_domain: rtPrimary,
                  company_name: rtCompany,
                  additional_domains: rtExtra.split(',').map((s) => s.trim()).filter(Boolean),
                  approve_active_recon: rtActiveApprove,
                  run_network_audit: rtNetAudit,
                  run_web_assessment: rtWebAudit,
                })
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-violet-600 hover:bg-violet-500 font-semibold text-white"
          >
            <Play className="w-3.5 h-3.5" /> Launch Red Team Reconnaissance
          </button>
        </div>

        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-3 text-xs">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Standalone Subdomain &amp; DNS Dangling-Record Recon</h2>
          </div>
          <p className="text-zinc-400">
            Queries CT logs, DNS A/AAAA/CNAME/MX/NS/TXT, wildcard detection, EndpointGalaxy, and flags potential dangling CNAMEs.
          </p>
          <input value={subDomain} onChange={(e) => setSubDomain(e.target.value)} placeholder="Target domain (e.g. example.com)" className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          <label className="flex items-center gap-2 text-zinc-300">
            <input type="checkbox" checked={subActiveWl} onChange={(e) => setSubActiveWl(e.target.checked)} className="accent-amber-500" />
            Enable Active Wordlist DNS Enumeration (bundled PathPlunderer)
          </label>
          {subActiveWl && (
            <label className="flex items-center gap-2 text-amber-300">
              <input type="checkbox" checked={subApproval} onChange={(e) => setSubApproval(e.target.checked)} />
              Confirm separate approval for active DNS queries
            </label>
          )}
          <button
            onClick={async () => {
              setErr('')
              try {
                await api.launchSubdomain({
                  project_id: selectedProjectId,
                  domain: subDomain,
                  active_wordlist_scan: subActiveWl,
                  approval_confirmed: subApproval,
                })
                onLaunched()
              } catch (e) {
                setErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 font-semibold text-black"
          >
            <Play className="w-3.5 h-3.5" /> Start Subdomain Discovery
          </button>
        </div>
      </div>

      {unverified.length > 0 && (
        <div className="bg-[#0A0A0A] border border-amber-700/60 rounded-lg p-4 space-y-2.5 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-amber-300">Unverified Discovery Review Queue ({unverified.length})</h3>
            <span className="text-zinc-400">Approve before running active scans on newly discovered assets.</span>
          </div>
          <div className="max-h-52 overflow-auto divide-y divide-zinc-800">
            {unverified.map((a) => (
              <div key={a.id} className="py-2 flex items-center justify-between gap-3">
                <div>
                  <span className="font-mono text-zinc-100">{a.value}</span>
                  <span className="ml-2 text-zinc-500">({a.asset_type} &bull; {a.discovery_source})</span>
                  <span className="ml-2"><VerificationBadge status={a.verification_status} /></span>
                </div>
                <div className="flex gap-1.5">
                  <button
                    onClick={() => api.reviewAssets(selectedProjectId, [a.id], 'approve', true).then(loadReconSurface)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-950/90 border border-emerald-700 text-emerald-300"
                  >
                    <Check className="w-3 h-3" /> Approve Scope
                  </button>
                  <button
                    onClick={() => api.reviewAssets(selectedProjectId, [a.id], 'exclude', false).then(loadReconSurface)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-red-950/80 border border-red-700 text-red-300"
                  >
                    <XCircle className="w-3 h-3" /> Exclude
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {selectedProjectId && <AssetGraph nodes={graph.nodes} edges={graph.edges} />}

      <CommandPreviewPanel selectedProjectId={selectedProjectId} defaultTool="endpointgalaxy" defaultTarget="lab.local" onOpenHelp={onOpenHelp} />
    </div>
  )
}
