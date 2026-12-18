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
import {
  Activity,
  CheckCircle2,
  Container,
  DownloadCloud,
  FolderKanban,
  Globe,
  PlayCircle,
  ShieldAlert,
  Wrench,
  XCircle,
} from 'lucide-react'
import { api } from '../api/client'
import { SeverityBadge, TaskStatusBadge } from '../components/Badges'
import { FlawHawkLogo } from '../components/FlawHawkLogo'
import type { OverviewData } from '../types'

const SEV_COLORS: Record<string, string> = {
  critical: '#ef4444',
  high: '#f97316',
  medium: '#f59e0b',
  low: '#22d3ee',
  informational: '#71717a',
}

const PIE_COLORS = ['#22d3ee', '#a78bfa', '#10b981', '#e879f9', '#f59e0b', '#34d399']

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
    return <div className="p-4 rounded border border-red-800 bg-red-950/50 text-red-300 text-sm">Failed to load dashboard: {err}</div>
  }
  if (!data) {
    return <div className="text-zinc-400 text-sm">Loading FlawHawk telemetry...</div>
  }

  const k = data.kpis
  const primaryCards = [
    { label: 'Total Projects', val: k.total_projects, icon: FolderKanban, color: 'text-cyan-400' },
    { label: 'Total Assets', val: k.total_assets, icon: Globe, color: 'text-emerald-400' },
    { label: 'Total Scans', val: k.total_scans, icon: PlayCircle, color: 'text-violet-400' },
    { label: 'Running Scans', val: k.running_jobs, icon: Activity, color: 'text-cyan-400' },
    { label: 'Completed Scans', val: k.completed_jobs, icon: CheckCircle2, color: 'text-emerald-400' },
    { label: 'Failed Scans', val: k.failed_jobs, icon: XCircle, color: 'text-red-400' },
    { label: 'Open Ports', val: k.open_ports, icon: ShieldAlert, color: 'text-amber-400' },
    { label: 'Total Findings', val: k.total_findings, icon: ShieldAlert, color: 'text-fuchsia-400' },
  ]

  const sevPills = [
    { label: 'Critical', val: k.critical_findings, cls: 'border-red-800/80 bg-red-950/40 text-red-400' },
    { label: 'High', val: k.high_findings, cls: 'border-orange-800/80 bg-orange-950/40 text-orange-400' },
    { label: 'Medium', val: k.medium_findings, cls: 'border-amber-800/80 bg-amber-950/40 text-amber-400' },
    { label: 'Low', val: k.low_findings, cls: 'border-cyan-800/80 bg-cyan-950/40 text-cyan-300' },
    { label: 'Informational', val: k.informational_findings, cls: 'border-zinc-800 bg-[#0A0A0A] text-zinc-400' },
  ]

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3.5">
          <FlawHawkLogo className="w-11 h-11 shrink-0" />
          <div>
            <h1 className="text-xl font-semibold text-zinc-100">Security Operations Dashboard</h1>
            <p className="text-xs text-zinc-400">Real-time attack surface inventory, job execution telemetry, tool health, and evidence-backed risk posture.</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => onNavigate('network')}
            className="px-3.5 py-2 rounded bg-cyan-500 hover:bg-cyan-400 text-xs font-semibold text-black transition"
          >
            + Launch Network Scan
          </button>
          <button
            onClick={() => onNavigate('web')}
            className="px-3.5 py-2 rounded bg-[#101010] hover:bg-zinc-900 border border-zinc-800 text-xs font-medium text-emerald-400 transition"
          >
            + Web Assessment
          </button>
        </div>
      </div>

      {/* Primary KPIs */}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-8 gap-3">
        {primaryCards.map((c) => {
          const Icon = c.icon
          return (
            <div key={c.label} className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-3.5 hover:border-zinc-700 transition">
              <div className="flex items-center justify-between text-zinc-400 text-[11px] uppercase tracking-wider gap-1">
                <span className="leading-tight">{c.label}</span>
                <Icon className={`w-4 h-4 shrink-0 ${c.color}`} />
              </div>
              <div className="mt-2 text-2xl font-bold text-zinc-100">{c.val}</div>
            </div>
          )
        })}
      </div>

      {/* Severity Breakdown */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        {sevPills.map((s) => (
          <div key={s.label} className={`rounded-lg border px-3.5 py-2.5 flex items-center justify-between gap-2 min-w-0 ${s.cls}`}>
            <span className="text-[11px] font-semibold uppercase tracking-wider truncate">{s.label}</span>
            <span className="text-lg font-bold shrink-0">{s.val}</span>
          </div>
        ))}
      </div>

      {/* Infrastructure Health Summary Row (Tool Health, Docker Health, Burp Suite, Updates) */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
        <div
          onClick={() => onNavigate('tools')}
          className="cursor-pointer bg-[#0A0A0A] border border-zinc-800/90 hover:border-cyan-700/60 rounded-lg p-4 flex items-center justify-between transition"
        >
          <div>
            <div className="text-xs text-zinc-400">Tool Health &amp; Wordlists</div>
            <div className="text-base font-bold text-zinc-100 mt-1">
              {data.tool_health ? `${data.tool_health.installed}/${data.tool_health.total} Active` : 'Inspect Tools'}
            </div>
            <div className="text-[11px] text-emerald-400 mt-0.5">
              {data.tool_health ? `${data.tool_health.wordlists_count} bundled discovery wordlists` : 'Bundled engines online'}
            </div>
          </div>
          <Wrench className="w-6 h-6 text-cyan-400" />
        </div>

        <div
          onClick={() => onNavigate('tools')}
          className="cursor-pointer bg-[#0A0A0A] border border-zinc-800/90 hover:border-violet-700/60 rounded-lg p-4 flex items-center justify-between transition"
        >
          <div>
            <div className="text-xs text-zinc-400">Docker Infrastructure Health</div>
            <div className="text-base font-bold text-zinc-100 mt-1">
              {data.docker_health?.available
                ? `${data.docker_health.containers_running}/${data.docker_health.containers_total} Running`
                : 'Native Local Runtime'}
            </div>
            <div className="text-[11px] text-zinc-400 mt-0.5">
              {data.docker_health?.resources?.memory_used_gb !== undefined
                ? `RAM: ${data.docker_health.resources.memory_used_gb}/${data.docker_health.resources.memory_total_gb} GB (${data.docker_health.resources.memory_percent}%)`
                : 'Host telemetry active'}
            </div>
          </div>
          <Container className={`w-6 h-6 ${data.docker_health?.available ? 'text-emerald-400' : 'text-violet-400'}`} />
        </div>

        <div
          onClick={() => onNavigate('burp')}
          className="cursor-pointer bg-[#0A0A0A] border border-zinc-800/90 hover:border-amber-700/60 rounded-lg p-4 flex items-center justify-between transition"
        >
          <div>
            <div className="text-xs text-zinc-400">Burp Suite Bridge</div>
            <div className={`text-base font-bold mt-1 ${data.burp_status?.enabled ? 'text-emerald-400' : 'text-zinc-200'}`}>
              {data.burp_status?.enabled ? 'Enabled (Proxy Active)' : 'Disabled (Standby)'}
            </div>
            <div className="text-[11px] text-zinc-400 mt-0.5 font-mono truncate max-w-[200px]">
              {data.burp_status?.proxy_url || '127.0.0.1:8080'}
            </div>
          </div>
          <ShieldAlert className={`w-6 h-6 ${data.burp_status?.enabled ? 'text-emerald-400' : 'text-amber-400'}`} />
        </div>

        <div
          onClick={() => onNavigate('settings')}
          className="cursor-pointer bg-[#0A0A0A] border border-zinc-800/90 hover:border-fuchsia-700/60 rounded-lg p-4 flex items-center justify-between transition"
        >
          <div>
            <div className="text-xs text-zinc-400">Latest Updates &amp; Backups</div>
            <div className="text-base font-bold text-zinc-100 mt-1">
              v{data.latest_updates?.installed_version || '2.0.0'}
            </div>
            <div className="text-[11px] text-zinc-400 mt-0.5">
              {data.latest_updates?.repo || 'VictorAzariah/FlawHawk'} &bull; {data.latest_updates?.backups_count ?? 0} backup(s)
            </div>
          </div>
          <DownloadCloud className="w-6 h-6 text-fuchsia-400" />
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-zinc-200 mb-3">Findings by Severity</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.charts.findings_by_severity}>
                <CartesianGrid strokeDasharray="3 3" stroke="#18181b" />
                <XAxis dataKey="name" stroke="#71717a" fontSize={12} />
                <YAxis stroke="#71717a" fontSize={12} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#101010', borderColor: '#27272a', fontSize: 12 }} />
                <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                  {data.charts.findings_by_severity.map((entry) => (
                    <Cell key={entry.key} fill={SEV_COLORS[entry.key] || '#22d3ee'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-zinc-200 mb-3">Assets by Type</h2>
          <div className="h-56">
            {data.charts.assets_by_type.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-zinc-500">No discovered assets yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={data.charts.assets_by_type} dataKey="value" nameKey="name" cx="50%" cy="50%" outerRadius={78} label>
                    {data.charts.assets_by_type.map((_, idx) => (
                      <Cell key={idx} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#101010', borderColor: '#27272a', fontSize: 12 }} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-zinc-200 mb-3">Open Ports by Service</h2>
          <div className="h-56">
            {data.charts.open_ports_by_service.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-zinc-500">No open port records yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.charts.open_ports_by_service}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#18181b" />
                  <XAxis dataKey="name" stroke="#71717a" fontSize={11} />
                  <YAxis stroke="#71717a" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#101010', borderColor: '#27272a', fontSize: 12 }} />
                  <Bar dataKey="value" fill="#10b981" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4">
          <h2 className="text-sm font-semibold text-zinc-200 mb-3">Assessment History</h2>
          <div className="h-56">
            {data.charts.assessment_history.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-zinc-500">No assessment runs completed yet</div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.charts.assessment_history}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#18181b" />
                  <XAxis dataKey="date" stroke="#71717a" fontSize={10} />
                  <YAxis stroke="#71717a" fontSize={12} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#101010', borderColor: '#27272a', fontSize: 12 }} />
                  <Area type="monotone" dataKey="findings" stroke="#22d3ee" fill="#06b6d4" fillOpacity={0.2} />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>
      </div>

      {/* Operational Lists */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-zinc-200">Active Tasks</h2>
            <button onClick={() => onNavigate('live-scanner')} className="text-xs text-cyan-400 hover:underline">Live Scanner →</button>
          </div>
          {data.active_tasks.length === 0 ? (
            <p className="text-xs text-zinc-500">No active running scans.</p>
          ) : (
            <div className="space-y-2">
              {data.active_tasks.map((t) => (
                <div key={t.id} className="bg-[#050505] border border-zinc-800 rounded p-2.5 flex items-center justify-between text-xs">
                  <div className="min-w-0">
                    <div className="font-medium text-zinc-200 truncate">{t.operation}</div>
                    <div className="text-zinc-400 truncate">{t.target} &bull; {t.phase}</div>
                  </div>
                  <TaskStatusBadge status={t.status} />
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-zinc-200">Recent Findings</h2>
            <button onClick={() => onNavigate('vulnerabilities')} className="text-xs text-cyan-400 hover:underline">View All →</button>
          </div>
          {data.recent_findings.length === 0 ? (
            <p className="text-xs text-zinc-500">No findings discovered yet.</p>
          ) : (
            <div className="space-y-2">
              {data.recent_findings.map((f) => (
                <div key={f.id} className="bg-[#050505] border border-zinc-800 rounded p-2.5 flex items-center justify-between gap-2 text-xs">
                  <div className="min-w-0">
                    <div className="font-medium text-zinc-200 truncate">{f.title}</div>
                    <div className="text-zinc-400 truncate">{f.asset} &bull; {f.detection_tool}</div>
                  </div>
                  <SeverityBadge severity={f.severity} />
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-zinc-200">Recent Activity</h2>
            <button onClick={() => onNavigate('evidence')} className="text-xs text-cyan-400 hover:underline">Evidence →</button>
          </div>
          {!data.recent_activity?.length ? (
            <p className="text-xs text-zinc-500">No activity events recorded yet.</p>
          ) : (
            <div className="space-y-2 max-h-60 overflow-auto">
              {data.recent_activity.map((act) => (
                <div key={act.id} className="bg-[#050505] border border-zinc-800 rounded p-2.5 text-xs">
                  <div className="flex items-center justify-between text-[11px] text-zinc-500">
                    <span className="font-mono text-violet-400">{act.event_type}</span>
                    <span>{(act.created_at || '').slice(11, 19)}</span>
                  </div>
                  <div className="text-zinc-300 mt-0.5 break-words">{act.detail}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
