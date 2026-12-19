import { useEffect, useState } from 'react'
import { CloudDownload, CloudUpload, Download, FileText, Mail, RefreshCw, Send } from 'lucide-react'
import { api } from '../api/client'
import type { EmailConfigPublic, GCloudStatus, Project } from '../types'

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
  const [gcloud, setGcloud] = useState<GCloudStatus | null>(null)
  const [bucketUri, setBucketUri] = useState('')
  const [prefix, setPrefix] = useState('flawhawk-results')
  const [gcpProject, setGcpProject] = useState('')
  const [gcsEnabled, setGcsEnabled] = useState(false)
  const [gcsObjects, setGcsObjects] = useState<string[]>([])
  const [gcsMsg, setGcsMsg] = useState('')
  const [gcsErr, setGcsErr] = useState('')
  const [emailCfg, setEmailCfg] = useState<EmailConfigPublic | null>(null)
  const [emailTo, setEmailTo] = useState('')
  const [emailSubject, setEmailSubject] = useState('')
  const [emailNote, setEmailNote] = useState('')
  const [emailFmt, setEmailFmt] = useState<'html' | 'docx' | 'pdf' | 'json'>('html')
  const [emailMsg, setEmailMsg] = useState('')
  const [emailErr, setEmailErr] = useState('')
  const [sendingEmail, setSendingEmail] = useState(false)

  const loadGCloud = async () => {
    try {
      const s = await api.getGCloudStatus()
      setGcloud(s)
      setBucketUri(s.config?.bucket_uri || '')
      setPrefix(s.config?.prefix || 'flawhawk-results')
      setGcpProject(s.config?.gcp_project || s.active_project || '')
      setGcsEnabled(Boolean(s.config?.enabled))
    } catch {
      // ignore
    }
  }

  const loadEmail = async () => {
    try {
      const e = await api.getEmailStatus()
      setEmailCfg(e)
      if (!emailTo && e.default_recipient) setEmailTo(e.default_recipient)
      if (e.default_format) setEmailFmt(e.default_format)
    } catch {
      // ignore
    }
  }

  useEffect(() => {
    loadGCloud()
    loadEmail()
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

      {/* Opt-In Google Cloud Storage (gcloud) Export & Sync */}
      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
              <CloudUpload className="w-4 h-4 text-cyan-400" /> Google Cloud Storage (gcloud) Scan Result Export &amp; Fetch
            </h2>
            <p className="text-zinc-400">
              Opt-in backup &amp; sync of redacted HTML/DOCX/PDF/JSON reports to your own authorized GCS bucket using local <code className="text-cyan-300">gcloud</code> / <code className="text-cyan-300">gsutil</code> CLI credentials.
            </p>
          </div>
          <button
            type="button"
            onClick={loadGCloud}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#101010] border border-zinc-800 text-zinc-300"
          >
            <RefreshCw className="w-3 h-3" /> Check gcloud Status
          </button>
        </div>

        {gcloud && (
          <div className="flex flex-wrap gap-3 text-[11px] p-2.5 rounded bg-[#050505] border border-zinc-800">
            <span className={gcloud.installed ? 'text-emerald-300' : 'text-amber-300'}>
              gcloud CLI: <strong>{gcloud.installed ? 'Installed' : 'Not Installed'}</strong>
            </span>
            <span className="text-zinc-400">
              Account: <strong className="text-zinc-200">{gcloud.active_account || 'Not logged in (`gcloud auth login`)'}</strong>
            </span>
            {gcloud.install_hint && <span className="text-zinc-400">{gcloud.install_hint}</span>}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
          <label className="flex items-center gap-2 text-zinc-200 p-2 rounded bg-[#050505] border border-zinc-800">
            <input type="checkbox" checked={gcsEnabled} onChange={(e) => setGcsEnabled(e.target.checked)} />
            Enable GCS Export
          </label>
          <input
            value={bucketUri}
            onChange={(e) => setBucketUri(e.target.value)}
            placeholder="gs://my-flawhawk-reports"
            className="md:col-span-2 p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
          />
          <input
            value={prefix}
            onChange={(e) => setPrefix(e.target.value)}
            placeholder="flawhawk-results"
            className="p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={async () => {
              setGcsErr('')
              setGcsMsg('')
              try {
                const updatedCfg = await api.updateGCloudConfig({ enabled: gcsEnabled, bucket_uri: bucketUri, prefix, gcp_project: gcpProject })
                setGcloud((prev) => (prev ? { ...prev, config: updatedCfg } : prev))
                setGcsMsg('Saved GCS configuration.')
              } catch (e) {
                setGcsErr((e as Error).message)
              }
            }}
            className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-700 text-zinc-200 hover:border-cyan-500"
          >
            Save Bucket Config
          </button>
          {selectedProjectId && (['html', 'docx', 'pdf', 'json'] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              onClick={async () => {
                setGcsErr('')
                setGcsMsg('')
                try {
                  const res = await api.exportGCloud({
                    project_id: selectedProjectId,
                    format: fmt,
                    bucket_uri: bucketUri || undefined,
                    run_id: runId || undefined,
                    module: moduleFilter !== 'combined' ? moduleFilter : undefined,
                  })
                  setGcsMsg(`Uploaded to ${res.destination_uri}`)
                } catch (e) {
                  setGcsErr((e as Error).message)
                }
              }}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-cyan-950/60 border border-cyan-600/60 text-cyan-300 uppercase"
            >
              <CloudUpload className="w-3 h-3" /> Upload {fmt} to GCS
            </button>
          ))}
          <button
            type="button"
            onClick={async () => {
              setGcsErr('')
              setGcsMsg('')
              try {
                const res = await api.listGCloudObjects(bucketUri)
                setGcsObjects(res.objects || [])
                if (res.error) setGcsErr(res.error)
                else setGcsMsg(`Found ${(res.objects || []).length} remote objects.`)
              } catch (e) {
                setGcsErr((e as Error).message)
              }
            }}
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#101010] border border-zinc-700 text-zinc-200"
          >
            <CloudDownload className="w-3 h-3" /> List Remote Artifacts
          </button>
        </div>

        {gcsErr && <div className="p-2 rounded bg-red-950/50 border border-red-800 text-red-200">{gcsErr}</div>}
        {gcsMsg && <div className="p-2 rounded bg-emerald-950/40 border border-emerald-800 text-emerald-200">{gcsMsg}</div>}

        {gcsObjects.length > 0 && (
          <div className="space-y-1 max-h-40 overflow-auto p-2 rounded bg-[#050505] border border-zinc-800">
            {gcsObjects.map((obj) => (
              <div key={obj} className="flex items-center justify-between gap-2 font-mono text-[11px] text-zinc-300">
                <span className="truncate">{obj}</span>
                <button
                  type="button"
                  onClick={async () => {
                    setGcsErr('')
                    try {
                      const dl = await api.fetchGCloudObject(obj)
                      setGcsMsg(`Downloaded to ${dl.local_path}`)
                    } catch (e) {
                      setGcsErr((e as Error).message)
                    }
                  }}
                  className="px-2 py-0.5 rounded bg-[#101010] border border-zinc-700 text-cyan-300 shrink-0"
                >
                  Fetch Local
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Optional Email Scan Report Delivery (SMTP) */}
      <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-5 space-y-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100 flex items-center gap-2">
              <Mail className="w-4 h-4 text-emerald-400" /> Send Scan Results Report via Email (Optional)
            </h2>
            <p className="text-zinc-400">
              Opt-in delivery of redacted HTML/DOCX/PDF/JSON reports to the email address(es) you provide. Configure SMTP credentials in <strong>Settings</strong>.
            </p>
          </div>
          <span className={`px-2 py-0.5 rounded border text-[11px] font-semibold ${emailCfg?.enabled ? 'border-emerald-600/60 bg-emerald-950/50 text-emerald-300' : 'border-zinc-700 bg-[#101010] text-zinc-400'}`}>
            {emailCfg?.enabled ? `Enabled (${emailCfg.smtp_host || 'no host'})` : 'Disabled (Optional)'}
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="md:col-span-2">
            <label className="block text-zinc-400 mb-1">Recipient Email Address(es) (comma-separated, max 10)</label>
            <input
              type="text"
              value={emailTo}
              onChange={(e) => setEmailTo(e.target.value)}
              placeholder="security-team@example.com"
              className="w-full p-2 rounded bg-[#050505] border border-zinc-800 font-mono text-zinc-100"
            />
          </div>
          <div>
            <label className="block text-zinc-400 mb-1">Report Format</label>
            <select
              value={emailFmt}
              onChange={(e) => setEmailFmt(e.target.value as 'html' | 'docx' | 'pdf' | 'json')}
              className="w-full p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100 uppercase"
            >
              <option value="html">HTML</option>
              <option value="docx">DOCX</option>
              <option value="pdf">PDF</option>
              <option value="json">JSON</option>
            </select>
          </div>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <input
            value={emailSubject}
            onChange={(e) => setEmailSubject(e.target.value)}
            placeholder="Custom subject (optional)"
            className="p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100"
          />
          <input
            value={emailNote}
            onChange={(e) => setEmailNote(e.target.value)}
            placeholder="Optional message note included in body"
            className="p-2 rounded bg-[#050505] border border-zinc-800 text-zinc-100"
          />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            disabled={!selectedProjectId || sendingEmail || !emailTo.trim()}
            onClick={async () => {
              setEmailErr('')
              setEmailMsg('')
              setSendingEmail(true)
              try {
                const res = await api.sendEmailReport({
                  project_id: selectedProjectId,
                  recipients: emailTo.trim(),
                  format: emailFmt,
                  run_id: runId || undefined,
                  module: moduleFilter !== 'combined' ? moduleFilter : undefined,
                  subject: emailSubject.trim(),
                  note: emailNote.trim(),
                })
                setEmailMsg(`Sent ${res.filename} (${res.bytes} bytes) to ${res.recipients.join(', ')}`)
              } catch (e) {
                setEmailErr((e as Error).message)
              } finally {
                setSendingEmail(false)
              }
            }}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded bg-emerald-700 hover:bg-emerald-600 disabled:opacity-50 font-semibold text-white"
          >
            <Send className="w-3.5 h-3.5" /> {sendingEmail ? 'Sending...' : 'Send Report to Email'}
          </button>
          {emailCfg?.last_sent_at && (
            <span className="text-[11px] text-zinc-400">Last sent: {emailCfg.last_status || emailCfg.last_sent_at}</span>
          )}
        </div>
        {emailErr && <div className="p-2 rounded bg-red-950/50 border border-red-800 text-red-200">{emailErr}</div>}
        {emailMsg && <div className="p-2 rounded bg-emerald-950/40 border border-emerald-800 text-emerald-200">{emailMsg}</div>}
      </div>
    </div>
  )
}
