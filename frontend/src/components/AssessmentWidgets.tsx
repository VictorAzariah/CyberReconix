import { useEffect, useState } from 'react'
import { CheckSquare, HelpCircle, Terminal } from 'lucide-react'
import { api } from '../api/client'
import type { ChecklistItem, Project, ScanProfile } from '../types'

export function ProjectProfileToolbar({
  selectedProjectId,
  onSelectProject,
  onProfileSelected,
  showChecklist,
  onToggleChecklist,
}: {
  selectedProjectId: string
  onSelectProject: (id: string) => void
  onProfileSelected?: (p: ScanProfile) => void
  showChecklist: boolean
  onToggleChecklist: () => void
}) {
  const [projects, setProjects] = useState<Project[]>([])
  const [profiles, setProfiles] = useState<ScanProfile[]>([])
  const [selectedProfileId, setSelectedProfileId] = useState('')

  useEffect(() => {
    api.listProjects().then((list) => {
      setProjects(list)
      if (!selectedProjectId && list[0]) onSelectProject(list[0].id)
    }).catch(() => {})
    api.listProfiles().then(setProfiles).catch(() => {})
  }, [])

  return (
    <div className="flex flex-wrap items-center gap-2">
      <select
        value={selectedProfileId}
        onChange={(e) => {
          setSelectedProfileId(e.target.value)
          const p = profiles.find((x) => x.id === e.target.value)
          if (p && onProfileSelected) onProfileSelected(p)
        }}
        className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-zinc-200 focus:border-cyan-500 outline-none"
      >
        <option value="">Load Scan Profile...</option>
        {profiles.map((p) => (
          <option key={p.id} value={p.id}>{p.name}</option>
        ))}
      </select>
      <select
        value={selectedProjectId}
        onChange={(e) => onSelectProject(e.target.value)}
        className="px-3 py-1.5 rounded bg-[#101010] border border-zinc-800 text-xs text-zinc-100 focus:border-cyan-500 outline-none"
      >
        <option value="">Select Project...</option>
        {projects.map((p) => (
          <option key={p.id} value={p.id}>{p.name}</option>
        ))}
      </select>
      <button
        onClick={onToggleChecklist}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 text-xs text-zinc-200"
      >
        <CheckSquare className="w-3.5 h-3.5 text-cyan-400" />
        {showChecklist ? 'Hide Checklist' : 'Pre-Scan Checklist'}
      </button>
    </div>
  )
}

export function PreScanChecklistPanel({
  show,
  filterIds,
  onOpenHelp,
}: {
  show: boolean
  filterIds?: string[]
  onOpenHelp?: (tool: string) => void
}) {
  const [checklist, setChecklist] = useState<ChecklistItem[]>([])
  const [checkedTools, setCheckedTools] = useState<Record<string, boolean>>({})

  useEffect(() => {
    api.getChecklist().then((r) => {
      setChecklist(r.checklist)
      const init: Record<string, boolean> = {}
      r.checklist.forEach((c) => {
        init[c.id] = c.default_enabled
      })
      setCheckedTools(init)
    }).catch(() => {})
  }, [])

  if (!show) return null

  const items = filterIds ? checklist.filter((c) => filterIds.includes(c.id)) : checklist

  return (
    <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-zinc-100">Pre-Scan Tool &amp; Safety Checklist</h2>
        <span className="text-[11px] text-zinc-400">Safe low-impact checks selected by default; high-impact modules require separate explicit approval.</span>
      </div>
      {checklist.length === 0 ? (
        <div className="text-zinc-400 text-xs py-2">Loading tool availability and pre-scan safety checklist...</div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
          {items.map((item) => (
            <label
              key={item.id}
              className={`flex items-start gap-2 p-2.5 rounded border cursor-pointer transition ${
                checkedTools[item.id] ? 'bg-cyan-950/25 border-cyan-600/60' : 'bg-[#050505] border-zinc-800/80'
              }`}
            >
              <input
                type="checkbox"
                checked={Boolean(checkedTools[item.id])}
                onChange={(e) => setCheckedTools({ ...checkedTools, [item.id]: e.target.checked })}
                className="mt-0.5 accent-cyan-500"
              />
              <div className="min-w-0 flex-1">
                <div className="font-semibold text-zinc-200 flex flex-wrap items-center justify-between gap-1.5">
                  <span>{item.name}</span>
                  <div className="flex items-center gap-1">
                    {item.requires_separate_approval && (
                      <span className="px-1.5 py-0.5 rounded bg-amber-950/80 text-amber-300 border border-amber-700/60 text-[10px]">
                        Approval Gate
                      </span>
                    )}
                    {onOpenHelp && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.preventDefault()
                          e.stopPropagation()
                          onOpenHelp(item.tool.replace('cyberreconix_', ''))
                        }}
                        className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-[#101010] border border-zinc-700 text-cyan-300 hover:border-cyan-500 text-[10px]"
                        title="Open tool help"
                      >
                        <HelpCircle className="w-2.5 h-2.5" /> Help
                      </button>
                    )}
                  </div>
                </div>
                <div className="text-[11px] text-zinc-400 mt-0.5">{item.purpose}</div>
                <div className="text-[10px] text-zinc-500 mt-1">
                  {item.available ? `v${item.installed_version}` : 'Missing'} &bull; {item.execution_mode} &bull; Impact: {item.expected_impact}
                </div>
              </div>
            </label>
          ))}
        </div>
      )}
    </div>
  )
}

export function CommandPreviewPanel({
  selectedProjectId,
  defaultTool = 'nmap',
  defaultTarget = '127.0.0.1',
  onOpenHelp,
}: {
  selectedProjectId: string
  defaultTool?: string
  defaultTarget?: string
  onOpenHelp?: (tool: string) => void
}) {
  const [cmdTool, setCmdTool] = useState(defaultTool)
  const [cmdTarget, setCmdTarget] = useState(defaultTarget)
  const [cmdPreview, setCmdPreview] = useState('')
  const [err, setErr] = useState('')

  return (
    <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4 space-y-3 text-xs">
      <div className="flex items-center gap-2 font-semibold text-zinc-200">
        <Terminal className="w-4 h-4 text-cyan-400" /> Validated Custom Tool Command Builder
      </div>
      <div className="flex flex-wrap gap-2">
        <select
          value={cmdTool}
          onChange={(e) => setCmdTool(e.target.value)}
          className="p-2 rounded bg-[#101010] border border-zinc-800 text-zinc-100"
        >
          <option value="nmap">Nmap</option>
          <option value="pathplunderer">PathPlunderer</option>
          <option value="endpointgalaxy">EndpointGalaxy</option>
          <option value="nuclei">Nuclei (Safe Tags)</option>
          <option value="katana">Katana</option>
          <option value="wapiti">Wapiti (Safe Profile)</option>
          <option value="offat">OWASP OFFAT</option>
          <option value="httpx">httpx</option>
          <option value="whatweb">WhatWeb</option>
          <option value="ssh_audit">ssh-audit</option>
          <option value="sslscan">sslscan</option>
          <option value="dnsx">dnsx</option>
          <option value="subfinder">Subfinder</option>
          <option value="trivy">Trivy</option>
          <option value="gobuster">Gobuster</option>
          <option value="feroxbuster">Feroxbuster</option>
          <option value="zap">OWASP ZAP Baseline</option>
        </select>
        {onOpenHelp && (
          <button
            type="button"
            onClick={() => onOpenHelp(cmdTool === 'endpointgalaxy' ? 'endpoint_galaxy' : cmdTool)}
            className="inline-flex items-center gap-1 px-2.5 py-2 rounded bg-[#101010] border border-zinc-700 text-cyan-300"
          >
            <HelpCircle className="w-3.5 h-3.5" /> Help
          </button>
        )}
        <input
          value={cmdTarget}
          onChange={(e) => setCmdTarget(e.target.value)}
          placeholder="Target"
          className="flex-1 min-w-[200px] p-2 rounded bg-[#101010] border border-zinc-800 font-mono text-zinc-100"
        />
        <button
          onClick={async () => {
            setErr('')
            try {
              const res = await api.previewCommand({
                tool: cmdTool,
                project_id: selectedProjectId || undefined,
                target: cmdTarget,
                options: {},
              })
              setCmdPreview(res.command_preview)
            } catch (e) {
              setErr((e as Error).message)
            }
          }}
          className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 border border-cyan-600/50 text-cyan-300 font-medium"
        >
          Preview Validated Command
        </button>
      </div>
      {err && <div className="text-red-400">{err}</div>}
      {cmdPreview && (
        <pre className="p-2.5 rounded bg-[#050505] border border-zinc-800 font-mono text-cyan-300 whitespace-pre-wrap break-all">
          {cmdPreview}
        </pre>
      )}
    </div>
  )
}
