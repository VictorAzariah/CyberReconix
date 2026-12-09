import { useEffect, useState } from 'react'
import { Check, Download, Plus, ShieldCheck, Trash2, X } from 'lucide-react'
import { api } from '../api/client'
import { VerificationBadge } from '../components/Badges'
import type { Asset, Project, ScopePolicy } from '../types'

const ALL_CATEGORIES = [
  'port_scan',
  'service_enum',
  'web_assessment',
  'directory_discovery',
  'subdomain_passive',
  'subdomain_active',
  'cloud_passive',
  'cloud_metadata',
  'container_scan',
  'auth_posture',
]

const EMPTY_SCOPE: ScopePolicy = {
  authorized_ips: ['127.0.0.1'],
  authorized_cidrs: [],
  authorized_domains: ['localhost'],
  excluded_ips: [],
  excluded_domains: [],
  permitted_categories: [
    'port_scan',
    'service_enum',
    'web_assessment',
    'directory_discovery',
    'subdomain_passive',
    'cloud_passive',
    'container_scan',
    'auth_posture',
  ],
  testing_window_enabled: false,
  testing_window_start: '00:00',
  testing_window_end: '23:59',
  rate_limit_rps: 2.0,
  max_concurrent_targets: 1,
  authorization_notes: '',
  contact_info: '',
}

export function ProjectsPage({
  selectedProjectId,
  onSelectProject,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
}) {
  const [projects, setProjects] = useState<Project[]>([])
  const [detail, setDetail] = useState<Project | null>(null)
  const [scope, setScope] = useState<ScopePolicy>(EMPTY_SCOPE)
  const [unverified, setUnverified] = useState<Asset[]>([])
  const [showCreate, setShowCreate] = useState(false)
  const [newName, setNewName] = useState('')
  const [newDesc, setNewDesc] = useState('')
  const [newAuthIps, setNewAuthIps] = useState('127.0.0.1')
  const [newAuthDomains, setNewAuthDomains] = useState('localhost')
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')

  const loadProjects = async () => {
    const list = await api.listProjects()
    setProjects(list)
    if (list.length > 0 && !selectedProjectId) {
      onSelectProject(list[0].id)
    }
  }

  const loadDetail = async (id: string) => {
    if (!id) return
    try {
      const [p, uv] = await Promise.all([
        api.getProject(id),
        api.listAssets({ project_id: id, verification_status: 'unverified' }),
      ])
      setDetail(p)
      if (p.scope) setScope(p.scope)
      setUnverified(uv)
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  useEffect(() => {
    loadProjects()
  }, [])

  useEffect(() => {
    if (selectedProjectId) loadDetail(selectedProjectId)
  }, [selectedProjectId])

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setErr('')
    try {
      const created = await api.createProject({
        name: newName,
        description: newDesc,
        notes: '',
        scope: {
          ...EMPTY_SCOPE,
          authorized_ips: newAuthIps.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
          authorized_domains: newAuthDomains.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
        },
      })
      setShowCreate(false)
      setNewName('')
      setNewDesc('')
      await loadProjects()
      onSelectProject(created.id)
      setMsg('Project created with isolated database scope.')
    } catch (ex) {
      setErr((ex as Error).message)
    }
  }

  const handleSaveScope = async () => {
    if (!detail) return
    setErr('')
    setMsg('')
    try {
      const updated = await api.updateScope(detail.id, scope)
      setScope(updated)
      setMsg('Authorization scope saved and enforced.')
    } catch (ex) {
      setErr((ex as Error).message)
    }
  }

  const handleSaveNotes = async () => {
    if (!detail) return
    await api.updateProject(detail.id, { notes: detail.notes, description: detail.description })
    setMsg('Project notes updated.')
  }

  const handleReviewAsset = async (assetId: string, action: 'approve' | 'exclude') => {
    if (!detail) return
    await api.reviewAssets(detail.id, [assetId], action, action === 'approve')
    await loadDetail(detail.id)
    await loadProjects()
  }

  const handleDelete = async (id: string) => {
    await api.deleteProject(id)
    const remaining = projects.filter((p) => p.id !== id)
    setProjects(remaining)
    setDetail(null)
    onSelectProject(remaining[0]?.id || '')
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Assessment Projects & Scope Enforcement</h1>
          <p className="text-xs text-slate-400">Each project maintains isolated assets, scope allowlists, exclusions, findings, and downloadable reports.</p>
        </div>
        <button
          onClick={() => setShowCreate(!showCreate)}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white"
        >
          <Plus className="w-4 h-4" /> New Project
        </button>
      </div>

      {msg && <div className="p-3 rounded border border-emerald-800 bg-emerald-950/40 text-emerald-300 text-xs">{msg}</div>}
      {err && <div className="p-3 rounded border border-red-800 bg-red-950/40 text-red-300 text-xs">{err}</div>}

      {showCreate && (
        <form onSubmit={handleCreate} className="bg-[#0b1222] border border-slate-700 rounded-lg p-4 space-y-3">
          <h3 className="text-sm font-semibold text-slate-200">Create Authorized Assessment Project</h3>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Project Name *</label>
              <input
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="e.g. Internal Lab Q4 Audit"
                className="w-full px-3 py-2 rounded bg-[#070c18] border border-slate-700 text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Description</label>
              <input
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                placeholder="Authorized assessment scope description"
                className="w-full px-3 py-2 rounded bg-[#070c18] border border-slate-700 text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Authorized IPs (comma or newline separated)</label>
              <textarea
                rows={2}
                value={newAuthIps}
                onChange={(e) => setNewAuthIps(e.target.value)}
                className="w-full px-3 py-2 rounded bg-[#070c18] border border-slate-700 text-xs font-mono text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Authorized Domains (comma or newline separated)</label>
              <textarea
                rows={2}
                value={newAuthDomains}
                onChange={(e) => setNewAuthDomains(e.target.value)}
                className="w-full px-3 py-2 rounded bg-[#070c18] border border-slate-700 text-xs font-mono text-slate-100"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowCreate(false)} className="px-3 py-1.5 rounded bg-slate-800 text-xs text-slate-300">
              Cancel
            </button>
            <button type="submit" className="px-4 py-1.5 rounded bg-sky-600 text-xs font-semibold text-white">
              Create Project
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Project Selector Sidebar */}
        <div className="lg:col-span-4 space-y-2">
          {projects.map((p) => (
            <div
              key={p.id}
              onClick={() => onSelectProject(p.id)}
              className={`cursor-pointer rounded-lg border p-3.5 transition ${
                selectedProjectId === p.id
                  ? 'bg-sky-950/30 border-sky-600'
                  : 'bg-[#0b1222] border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-sm font-semibold text-slate-100">{p.name}</div>
                  <div className="text-xs text-slate-400 mt-0.5">{p.description || 'No description'}</div>
                </div>
                <button
                  onClick={(ev) => {
                    ev.stopPropagation()
                    handleDelete(p.id)
                  }}
                  title="Delete project"
                  className="text-slate-500 hover:text-red-400 p-1"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
              <div className="mt-2.5 flex flex-wrap gap-3 text-[11px] text-slate-400">
                <span>{p.assets_count ?? 0} assets</span>
                <span>{p.findings_count ?? 0} findings</span>
                {(p.unverified_count ?? 0) > 0 && (
                  <span className="text-amber-400">{p.unverified_count} pending review</span>
                )}
              </div>
            </div>
          ))}
          {projects.length === 0 && (
            <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-6 text-center text-xs text-slate-400">
              No projects created yet. Click <strong>New Project</strong> to define an authorized engagement scope.
            </div>
          )}
        </div>

        {/* Project Detail + Scope Editor + Reports */}
        {detail && (
          <div className="lg:col-span-8 space-y-4">
            {/* Reports Download Bar */}
            <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-slate-100">{detail.name} — Reports & Exports</h2>
                <p className="text-xs text-slate-400">Download full assessment reports with automatic secret/credential redaction.</p>
              </div>
              <div className="flex flex-wrap gap-2">
                {(['html', 'docx', 'pdf'] as const).map((fmt) => (
                  <a
                    key={fmt}
                    href={`/api/projects/${detail.id}/reports/${fmt}`}
                    download
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200"
                  >
                    <Download className="w-3.5 h-3.5 text-sky-400" /> {fmt.toUpperCase()}
                  </a>
                ))}
              </div>
            </div>

            {/* Scope Policy Editor */}
            <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" /> Scope & Safety Controls
                </h3>
                <button
                  onClick={handleSaveScope}
                  className="px-3.5 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white"
                >
                  Save Scope Policy
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="block text-slate-400 mb-1">Authorized IPs (one per line)</label>
                  <textarea
                    rows={3}
                    value={scope.authorized_ips.join('\n')}
                    onChange={(e) => setScope({ ...scope, authorized_ips: e.target.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) })}
                    className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Authorized CIDRs</label>
                  <textarea
                    rows={3}
                    value={scope.authorized_cidrs.join('\n')}
                    onChange={(e) => setScope({ ...scope, authorized_cidrs: e.target.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) })}
                    className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Authorized Domains / Wildcards</label>
                  <textarea
                    rows={3}
                    value={scope.authorized_domains.join('\n')}
                    onChange={(e) => setScope({ ...scope, authorized_domains: e.target.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) })}
                    className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Excluded IPs / CIDRs</label>
                  <textarea
                    rows={3}
                    value={scope.excluded_ips.join('\n')}
                    onChange={(e) => setScope({ ...scope, excluded_ips: e.target.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) })}
                    className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Excluded Domains</label>
                  <textarea
                    rows={2}
                    value={scope.excluded_domains.join('\n')}
                    onChange={(e) => setScope({ ...scope, excluded_domains: e.target.value.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) })}
                    className="w-full p-2 rounded bg-[#070c18] border border-slate-700 font-mono text-slate-100"
                  />
                </div>
                <div className="space-y-2">
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <label className="block text-slate-400 mb-1">Max Rate (req/s)</label>
                      <input
                        type="number"
                        step="0.5"
                        min="0.1"
                        max="50"
                        value={scope.rate_limit_rps}
                        onChange={(e) => setScope({ ...scope, rate_limit_rps: parseFloat(e.target.value) || 2 })}
                        className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100"
                      />
                    </div>
                    <div>
                      <label className="block text-slate-400 mb-1">Max Concurrent Targets</label>
                      <input
                        type="number"
                        min="1"
                        max="10"
                        value={scope.max_concurrent_targets}
                        onChange={(e) => setScope({ ...scope, max_concurrent_targets: parseInt(e.target.value, 10) || 1 })}
                        className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100"
                      />
                    </div>
                  </div>
                  <label className="flex items-center gap-2 text-slate-300 pt-1">
                    <input
                      type="checkbox"
                      checked={scope.testing_window_enabled}
                      onChange={(e) => setScope({ ...scope, testing_window_enabled: e.target.checked })}
                    />
                    Restrict Active Scans to UTC Window ({scope.testing_window_start}–{scope.testing_window_end})
                  </label>
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1.5">Permitted Assessment Categories</label>
                <div className="flex flex-wrap gap-2">
                  {ALL_CATEGORIES.map((cat) => {
                    const checked = scope.permitted_categories.includes(cat)
                    return (
                      <label
                        key={cat}
                        className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border text-xs cursor-pointer ${
                          checked ? 'border-sky-700 bg-sky-950/50 text-sky-200' : 'border-slate-800 bg-[#070c18] text-slate-400'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) => {
                            const next = e.target.checked
                              ? [...scope.permitted_categories, cat]
                              : scope.permitted_categories.filter((c) => c !== cat)
                            setScope({ ...scope, permitted_categories: next })
                          }}
                        />
                        {cat}
                      </label>
                    )
                  })}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="block text-slate-400 mb-1">Authorization Notes / Reference</label>
                  <input
                    value={scope.authorization_notes}
                    onChange={(e) => setScope({ ...scope, authorization_notes: e.target.value })}
                    placeholder="Written authorization ticket / owner approval"
                    className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Emergency Contact</label>
                  <input
                    value={scope.contact_info}
                    onChange={(e) => setScope({ ...scope, contact_info: e.target.value })}
                    placeholder="security@organization.example"
                    className="w-full p-2 rounded bg-[#070c18] border border-slate-700 text-slate-100"
                  />
                </div>
              </div>
            </div>

            {/* Unverified Asset Review Queue */}
            <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4 space-y-3">
              <h3 className="text-sm font-semibold text-slate-100">
                Unverified Discovery Review Queue ({unverified.length})
              </h3>
              <p className="text-xs text-slate-400">
                Assets discovered passively in Enterprise or Subdomain intelligence are staged here. Approve assets to add them into authorized active scope, or exclude third-party infrastructure.
              </p>
              {unverified.length === 0 ? (
                <p className="text-xs text-slate-500">No unverified assets awaiting review.</p>
              ) : (
                <div className="space-y-1.5 max-h-56 overflow-auto">
                  {unverified.map((a) => (
                    <div key={a.id} className="bg-[#070c18] border border-slate-800 rounded px-3 py-2 flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2.5">
                        <VerificationBadge status={a.verification_status} />
                        <span className="font-mono text-slate-200">{a.value}</span>
                        <span className="text-slate-500">({a.asset_type} via {a.discovery_source})</span>
                      </div>
                      <div className="flex gap-1.5">
                        <button
                          onClick={() => handleReviewAsset(a.id, 'approve')}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-emerald-700 hover:bg-emerald-600 text-white"
                        >
                          <Check className="w-3 h-3" /> Approve
                        </button>
                        <button
                          onClick={() => handleReviewAsset(a.id, 'exclude')}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-red-800/80 hover:bg-red-700 text-white"
                        >
                          <X className="w-3 h-3" /> Exclude
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Project Notes */}
            <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-slate-100">Project Notes</h3>
                <button onClick={handleSaveNotes} className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200">
                  Save Notes
                </button>
              </div>
              <textarea
                rows={3}
                value={detail.notes}
                onChange={(e) => setDetail({ ...detail, notes: e.target.value })}
                className="w-full p-2.5 rounded bg-[#070c18] border border-slate-700 text-xs text-slate-200"
              />
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
