import { useState } from 'react'
import { Cloud, HelpCircle, Play } from 'lucide-react'
import { api } from '../api/client'
import { CommandPreviewPanel, NoProjectBanner, PreScanChecklistPanel, ProjectProfileToolbar, RiskSelectorPanel } from '../components/AssessmentWidgets'
import type { RiskLevel } from '../types'

export function CloudAssessmentPage({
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
  const [showChecklist, setShowChecklist] = useState(true)
  const [cloudDomains, setCloudDomains] = useState('')
  const [cloudStorageUrls, setCloudStorageUrls] = useState('')
  const [trivyTargets, setTrivyTargets] = useState('')
  const [trivyType, setTrivyType] = useState<'fs' | 'image' | 'config'>('fs')
  const [riskLevel, setRiskLevel] = useState<RiskLevel>('low')
  const [approveHighRisk, setApproveHighRisk] = useState(false)
  const [err, setErr] = useState('')

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Cloud, Container &amp; IaC Security Assessment</h1>
          <p className="text-xs text-zinc-400">
            DNS/CNAME cloud service correlation (AWS/Azure/GCP), read-only HEAD checks on explicitly scoped endpoints, and Trivy local/container scanning.
          </p>
        </div>
        <ProjectProfileToolbar
          selectedProjectId={selectedProjectId}
          onSelectProject={onSelectProject}
          showChecklist={showChecklist}
          onToggleChecklist={() => setShowChecklist(!showChecklist)}
        />
      </div>

      <PreScanChecklistPanel show={showChecklist} filterIds={['trivy_scan']} onOpenHelp={onOpenHelp} />

      <RiskSelectorPanel
        module="cloud"
        riskLevel={riskLevel}
        onChangeRisk={setRiskLevel}
        approveHighRisk={approveHighRisk}
        onChangeApproveHighRisk={setApproveHighRisk}
      />

      {err && <div className="p-3 rounded border border-red-700/70 bg-red-950/50 text-red-300 text-xs">{err}</div>}

      <NoProjectBanner selectedProjectId={selectedProjectId} />

      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Cloud className="w-4 h-4 text-fuchsia-400" />
            <h2 className="text-sm font-semibold text-zinc-100">Scoped Cloud Metadata &amp; Trivy Analysis</h2>
          </div>
          {onOpenHelp && (
            <div className="flex flex-wrap gap-1.5">
              {[
                { id: 'trivy', label: 'Trivy' },
                { id: 'cloud_enum', label: 'CloudEnum' },
                { id: 'lazys3', label: 'LazyS3' },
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
          Third-party bucket brute-forcing and object downloads are strictly disabled; metadata checks only execute on explicitly in-scope URLs.
        </p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div>
            <label className="block text-zinc-400 mb-1">Authorized Domains (DNS / Cloud CNAME Correlation)</label>
            <textarea rows={3} value={cloudDomains} onChange={(e) => setCloudDomains(e.target.value)} placeholder="example.com" className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Explicitly Scoped Cloud Storage URLs (Metadata HEAD Only)</label>
            <textarea rows={3} value={cloudStorageUrls} onChange={(e) => setCloudStorageUrls(e.target.value)} placeholder="https://bucket.s3.amazonaws.com" className="w-full p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div>
            <label className="block text-zinc-400 mb-1">Trivy Scan Type</label>
            <select value={trivyType} onChange={(e) => setTrivyType(e.target.value as 'fs' | 'image' | 'config')} className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100">
              <option value="fs">Filesystem / Local Repository (fs)</option>
              <option value="config">Infrastructure-as-Code / Dockerfile (config)</option>
              <option value="image">Local Container Image (image)</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label className="block text-zinc-400 mb-1">Local Trivy Targets (comma-separated paths or images)</label>
            <input value={trivyTargets} onChange={(e) => setTrivyTargets(e.target.value)} placeholder="/app or nginx:1.25-alpine" className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100" />
          </div>
        </div>
        <button
          onClick={async () => {
            setErr('')
            try {
              await api.launchCloud({
                project_id: selectedProjectId,
                domains: cloudDomains.split(/[\s,]+/).filter(Boolean),
                scoped_storage_urls: cloudStorageUrls.split(/[\s,]+/).filter(Boolean),
                local_trivy_targets: trivyTargets.split(',').map((s) => s.trim()).filter(Boolean),
                trivy_target_type: trivyType,
                risk_level: riskLevel,
                approve_high_risk_intrusive: approveHighRisk,
              })
              onLaunched()
            } catch (e) {
              setErr((e as Error).message)
            }
          }}
          disabled={!selectedProjectId || (riskLevel === 'high' && !approveHighRisk)}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-fuchsia-600 hover:bg-fuchsia-500 disabled:opacity-50 font-semibold text-white"
        >
          <Play className="w-3.5 h-3.5" /> Start Cloud &amp; Trivy Assessment
        </button>
      </div>

      <CommandPreviewPanel selectedProjectId={selectedProjectId} defaultTool="trivy" defaultTarget="." onOpenHelp={onOpenHelp} />
    </div>
  )
}
