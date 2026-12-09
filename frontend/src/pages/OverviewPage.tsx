import { useEffect, useState } from 'react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { Activity, AlertTriangle, FolderKanban, Globe, Network, Server, ShieldAlert } from 'lucide-react'
import { api } from '../api/client'
import { TaskStatusBadge } from '../components/Badges'
import type { OverviewData } from '../types'

const SEV_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#eab308',
  low: '#38bdf8',
  informational: '#64748b',
}

const PIE_COLORS = ['#38bdf8', '#818cf8', '#2dd4bf', '#fbbf24', '#a78bfa', '#34d399']

export function OverviewPage({ onNavigate }: { onNavigate: (tab: string) => void }) {
  const [data, setData] = useState<OverviewData | null>(null)
  const [err, setErr] = useState('')

  const load = async () => {
    try {
      const res = await api.getOverview()
      setData(res)
      setErr('')
    } catch (e) {
      setErr((e as Error).message)
    }
  }

  useEffect(() => {
    load()
    const timer = setInterval(load, 5000)
    return () => clearInterval(timer)
  }, [])

  if (err) {
    return <div className="p-4 rounded border border-red-800 bg-red-950/40 text-red-300 text-sm">Failed to load overview: {err}</div>
  }
  if (!data) {
    return <div className="text-slate-400 text-sm">Loading dashboard metrics...</div>
  }

  const k = data.kpis
  const primaryCards = [
    { label: 'Projects', val: k.total_projects, icon: FolderKanban, color: 'text-sky-400' },
    { label: 'Total Assets', val: k.total_assets, icon: Globe, color: 'text-indigo-400' },
    { label: 'IPs Assessed', val: k.ips_assessed, icon: Server, color: 'text-teal-400' },
    { label: 'Domains & Subs', val: k.domains_discovered, icon: Network, color: 'text-violet-400' },
    { label: 'Open Ports', val: k.open_ports, icon: Activity, color: 'text-amber-400' },
    { label: 'Web Servers', val: k.web_servers, icon: Globe, color: 'text-emerald-400' },
    { label: 'Total Findings', val: k.total_findings, icon: ShieldAlert, color: 'text-rose-400' },
    { label: 'Active Tasks', val: k.active_tasks_count, icon: AlertTriangle, color: 'text-cyan-400' },
  ]

  const sevPills = [
    { label: 'Critical', val: k.critical_findings, cls: 'border-red-800/70 bg-red-950/50 text-red-300' },
    { label: 'High', val: k.high_findings, cls: 'border-orange-800/70 bg-orange-950/50 text-orange-300' },
    { label: 'Medium', val: k.medium_findings, cls: 'border-amber-800/70 bg-amber-950/50 text-amber-300' },
    { label: 'Low', val: k.low_findings, cls: 'border-sky-800/70 bg-sky-950/50 text-sky-300' },
    { label: 'Informational', val: k.informational_findings, cls: 'border-slate-700 bg-slate-900 text-slate-300' },
  ]

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Security Posture Overview</h1>
          <p className="text-xs text-slate-400">Unified attack surface telemetry across authorized assessment projects.</p>
        </div>
        <button
          onClick={() => onNavigate('new-scan')}
          className="px-3.5 py-2 rounded-md bg-sky-600 hover:bg-sky-500 text-xs font-semibold text-white transition"
        >
          + Launch Assessment
        </button>
      </div>

      {/* Primary KPI Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-3">
        {primaryCards.map((c) => {
          const Icon = c.icon
          return (
            <div key={c.label} className="bg-[#0b1222] border border-slate-800 rounded-lg p-3.5">
              <div className="flex items-center justify-between text-slate-400 text-[11px] uppercase tracking-wider">
                <span>{c.label}</span>
                <Icon className={`w-4 h-4 ${c.color}`} />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-100">{c.val}</div>
            </div>
          )
        })}
      </div>

      {/* Severity Breakdown Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        {sevPills.map((s) => (
          <div key={s.label} className={`rounded-lg border px-3 py-2.5 flex items-center justify-between gap-2 min-w-0 ${s.cls}`}>
            <span className="text-[11px] font-medium uppercase truncate">{s.label}</span>
            <span className="text-lg font-bold shrink-0">{s.val}</span>
          </div>
        ))}
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Findings by Severity</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.charts.findings_by_severity}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                  {data.charts.findings_by_severity.map((entry) => (
                    <Cell key={entry.key} fill={SEV_COLORS[entry.key] || '#64748b'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Assets by Type</h2>
          <div className="h-56">
            {data.charts.assets_by_type.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">No assets discovered yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={data.charts.assets_by_type} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={78} label>
                    {data.charts.assets_by_type.map((_, idx) => (
                      <Cell key={idx} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Open Ports by Service</h2>
          <div className="h-56">
            {data.charts.open_ports_by_service.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">No open port records yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.charts.open_ports_by_service}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                  <Bar dataKey="value" fill="#2dd4bf" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Assessment History</h2>
          <div className="h-56">
            {data.charts.assessment_history.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">No assessment runs completed yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.charts.assessment_history}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="date" stroke="#94a3b8" fontSize={10} />
                  <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                  <Area type="monotone" dataKey="findings" stroke="#38bdf8" fill="#0284c7" fillOpacity={0.25} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Active Tasks & Recent Assessments */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-slate-200">Active Tasks</h2>
            <button onClick={() => onNavigate('live-scanner')} className="text-xs text-sky-400 hover:underline">
              Open Live Scanner →
            </button>
          </div>
          {data.active_tasks.length === 0 ? (
            <p className="text-xs text-slate-500">No tasks currently running.</p>
          ) : (
            <div className="space-y-2">
              {data.active_tasks.map((t) => (
                <div key={t.id} className="bg-[#070c18] border border-slate-800 rounded p-2.5 flex items-center justify-between text-xs">
                  <div>
                    <div className="font-medium text-slate-200">{t.operation}</div>
                    <div className="text-slate-400">{t.target} &bull; {t.phase}</div>
                  </div>
                  <TaskStatusBadge status={t.status} />
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Recently Completed Assessments</h2>
          {data.recent_assessments.length === 0 ? (
            <p className="text-xs text-slate-500">No assessments recorded yet.</p>
          ) : (
            <div className="space-y-2">
              {data.recent_assessments.map((r) => (
                <div key={r.id} className="bg-[#070c18] border border-slate-800 rounded p-2.5 flex items-center justify-between text-xs">
                  <div>
                    <div className="font-medium text-slate-200">{r.project_name} — {r.mode}</div>
                    <div className="text-slate-400">{r.summary}</div>
                  </div>
                  <div className="text-right">
                    <div className="text-slate-300 font-semibold">{r.findings_count} findings</div>
                    <div className="text-slate-500">{(r.started_at || '').slice(0, 16).replace('T', ' ')}</div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
