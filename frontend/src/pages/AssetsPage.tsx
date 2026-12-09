import { useEffect, useState } from 'react'
import { Network } from 'lucide-react'
import { api } from '../api/client'
import { AssetGraph } from '../components/AssetGraph'
import { VerificationBadge } from '../components/Badges'
import type { Asset, Project } from '../types'

const ASSET_TABS = [
  { id: '', label: 'All Assets' },
  { id: 'ip', label: 'IP Addresses' },
  { id: 'domain', label: 'Domains' },
  { id: 'subdomain', label: 'Subdomains' },
  { id: 'service', label: 'Services & Ports' },
  { id: 'cloud_resource', label: 'Cloud Resources' },
  { id: 'web_app', label: 'Web Applications' },
]

export function AssetsPage({
  selectedProjectId,
  onSelectProject,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
}) {
  const [projects, setProjects] = useState<Project[]>([])
  const [assetType, setAssetType] = useState('')
  const [assets, setAssets] = useState<Asset[]>([])
  const [graph, setGraph] = useState<{
    nodes: Array<{ id: string; label: string; type: string; verification_status: string; severity?: string }>
    edges: Array<{ id: string; source: string; target: string; relation: string }>
  }>({ nodes: [], edges: [] })
  const [showGraph, setShowGraph] = useState(true)

  useEffect(() => {
    api.listProjects().then((p) => {
      setProjects(p)
      if (!selectedProjectId && p[0]) onSelectProject(p[0].id)
    })
  }, [])

  const load = async () => {
    const list = await api.listAssets({
      project_id: selectedProjectId || undefined,
      asset_type: assetType || undefined,
    })
    setAssets(list)
    if (selectedProjectId) {
      const g = await api.getAssetGraph(selectedProjectId)
      setGraph(g)
    }
  }

  useEffect(() => {
    load()
  }, [selectedProjectId, assetType])

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Attack Surface Asset Inventory</h1>
          <p className="text-xs text-slate-400">Discovered IPs, domains, subdomains, services, cloud resources, web apps, and relationship graph.</p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={selectedProjectId}
            onChange={(e) => onSelectProject(e.target.value)}
            className="px-3 py-1.5 rounded bg-[#0b1222] border border-slate-700 text-xs text-slate-100"
          >
            <option value="">All Projects</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
          <button
            onClick={() => setShowGraph(!showGraph)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
          >
            <Network className="w-3.5 h-3.5 text-sky-400" /> {showGraph ? 'Hide Graph' : 'Show Graph'}
          </button>
        </div>
      </div>

      {showGraph && selectedProjectId && <AssetGraph nodes={graph.nodes} edges={graph.edges} />}

      <div className="flex flex-wrap gap-2">
        {ASSET_TABS.map((t) => (
          <button
            key={t.id}
            onClick={() => setAssetType(t.id)}
            className={`px-3 py-1.5 rounded text-xs font-medium border ${
              assetType === t.id
                ? 'bg-sky-950/60 border-sky-500 text-sky-200'
                : 'bg-[#0b1222] border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="bg-[#0b1222] border border-slate-800 rounded-lg overflow-auto">
        <table className="w-full text-left text-xs">
          <thead className="bg-[#070c18] text-slate-400 border-b border-slate-800">
            <tr>
              <th className="p-3">Type</th>
              <th className="p-3">Asset</th>
              <th className="p-3">IP / Domain</th>
              <th className="p-3">Port / Proto</th>
              <th className="p-3">Service / Tech</th>
              <th className="p-3">Source</th>
              <th className="p-3">Scope Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {assets.length === 0 ? (
              <tr>
                <td colSpan={7} className="p-6 text-center text-slate-500">No assets match the selected filter.</td>
              </tr>
            ) : (
              assets.map((a) => (
                <tr key={a.id} className="hover:bg-slate-900/40">
                  <td className="p-3 capitalize text-slate-300">{a.asset_type.replace('_', ' ')}</td>
                  <td className="p-3 font-mono text-sky-300">{a.value}</td>
                  <td className="p-3 font-mono text-slate-300">{a.ip_address || a.domain || '-'}</td>
                  <td className="p-3 text-slate-300">{a.port ? `${a.port}/${a.protocol || 'tcp'}` : '-'}</td>
                  <td className="p-3 text-slate-300">
                    {`${a.service_name} ${a.service_version}`.trim() ||
                      ((a.metadata?.technologies as string[] | undefined)?.join(', ') || '-')}
                  </td>
                  <td className="p-3 text-slate-400">{a.discovery_source}</td>
                  <td className="p-3"><VerificationBadge status={a.verification_status} /></td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
