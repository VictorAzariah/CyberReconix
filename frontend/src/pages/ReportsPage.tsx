import { useEffect, useState } from 'react'
import { Download, FileText } from 'lucide-react'
import { api } from '../api/client'
import type { Project } from '../types'

export function ReportsPage({
  selectedProjectId,
  onSelectProject,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
}) {
  const [projects, setProjects] = useState<Project[]>([])
  const [detail, setDetail] = useState<Project | null>(null)
  const [runId, setRunId] = useState('')
  const [moduleFilter, setModuleFilter] = useState('combined')

  useEffect(() => {
    api.listProjects().then((list) => {
      setProjects(list)
      if (!selectedProjectId && list[0]) onSelectProject(list[0].id)
    }).catch(() => {})
  }, [])

  useEffect(() => {
    if (!selectedProjectId) {
      setDetail(null)
      return
    }
    api.getProject(selectedProjectId).then((d) => {
      setDetail(d)
      setRunId('')
    }).catch(() => {})
  }, [selectedProjectId])

  const buildDownloadUrl = (fmt: 'html' | 'docx' | 'pdf') => {
    const q = new URLSearchParams()
    if (runId) q.set('run_id', runId)
    if (moduleFilter && moduleFilter !== 'combined') q.set('module', moduleFilter)
    const qs = q.toString()
    return `/api/projects/${selectedProjectId}/reports/${fmt}${qs ? `?${qs}` : ''}`
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">VAPT Reports &amp; Exports</h1>
          <p className="text-xs text-zinc-400">
            Generate redacted, client-ready HTML, DOCX, and PDF assessment reports scoped per project or individual scan run.
          </p>
        </div>
        <select
          value={selectedProjectId}
          onChange={(e) => onSelectProject(e.target.value)}
          className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-zinc-100"
        >
          <option value="">Select Project...</option>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
      </div>

      {!detail ? (
        <div className="bg-[#0A0A0A] border border-zinc-800 rounded-lg p-8 text-center text-xs text-zinc-500">
          Select or create an assessment project to generate downloadable reports.
        </div>
      ) : (
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-5 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 pb-4">
            <div className="flex items-center gap-2.5">
              <FileText className="w-5 h-5 text-cyan-400" />
              <div>
                <h2 className="text-base font-semibold text-zinc-100">{detail.name}</h2>
                <p className="text-zinc-400">{detail.description || 'Authorized security assessment project'}</p>
              </div>
            </div>
            <div className="text-right text-zinc-400">
              <div>Scope IPs: {(detail.scope?.authorized_ips || []).length} &bull; Domains: {(detail.scope?.authorized_domains || []).length}</div>
              <div>Recorded Runs: {(detail.runs || []).length}</div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div>
              <label className="block text-zinc-400 mb-1">Report Scope Filter (Full Project vs Individual Scan)</label>
              <select
                value={runId}
                onChange={(e) => setRunId(e.target.value)}
                className="w-full p-2.5 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
              >
                <option value="">All Project Findings &amp; Asset Inventory</option>
                {(detail.runs || []).map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.mode} — {(r.started_at || '').slice(0, 16).replace('T', ' ')} ({r.findings_count} findings)
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-zinc-400 mb-1">Assessment Module Report Filter</label>
              <select
                value={moduleFilter}
                onChange={(e) => setModuleFilter(e.target.value)}
                className="w-full p-2.5 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
              >
                <option value="combined">Combined VAPT Report</option>
                <option value="web">Web Assessment Report</option>
                <option value="api">API Security Assessment Report</option>
                <option value="network">Network Assessment Report</option>
                <option value="cloud">Cloud Assessment Report</option>
                <option value="redteam">Red Team Reconnaissance Report</option>
              </select>
            </div>
            <div className="flex flex-col justify-end">
              <div className="flex flex-wrap gap-2">
                {(['html', 'docx', 'pdf'] as const).map((fmt) => (
                  <a
                    key={fmt}
                    href={buildDownloadUrl(fmt)}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded bg-[#101010] hover:bg-zinc-900 border border-cyan-700/60 text-cyan-300 font-semibold uppercase"
                  >
                    <Download className="w-3.5 h-3.5" /> Export {fmt}
                  </a>
                ))}
              </div>
            </div>
          </div>

          <div className="p-3.5 rounded bg-[#050505] border border-zinc-800 text-zinc-400 space-y-1">
            <div className="font-semibold text-zinc-200">Included Report Sections:</div>
            <p>
              Executive Summary &bull; Authorization Scope &amp; Exclusions &bull; Methodology &amp; Rate Governance &bull; Asset Inventory &bull; Evidence-Backed Technical Findings (CWE / CVE / CVSS / OWASP Top 10 / Remediation) &bull; Command Appendices. All API keys and tokens are automatically scrubbed before export.
            </p>
          </div>
        </div>
      )}
    </div>
  )
}
