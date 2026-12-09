import { useEffect, useState } from 'react'
import {
  Activity,
  Bug,
  FolderKanban,
  Globe,
  LayoutDashboard,
  OctagonX,
  PlayCircle,
  Settings,
  Shield,
  Wrench,
} from 'lucide-react'
import { api } from './api/client'
import { AssetsPage } from './pages/AssetsPage'
import { LiveScannerPage } from './pages/LiveScannerPage'
import { NewScanPage } from './pages/NewScanPage'
import { OverviewPage } from './pages/OverviewPage'
import { ProjectsPage } from './pages/ProjectsPage'
import { SettingsPage } from './pages/SettingsPage'
import { ToolManagerPage } from './pages/ToolManagerPage'
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage'

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'projects', label: 'Projects & Scope', icon: FolderKanban },
  { id: 'new-scan', label: 'New Scan', icon: PlayCircle },
  { id: 'live-scanner', label: 'Live Scanner', icon: Activity },
  { id: 'assets', label: 'Assets & Graph', icon: Globe },
  { id: 'vulnerabilities', label: 'Vulnerabilities', icon: Bug },
  { id: 'tools', label: 'Tool Manager', icon: Wrench },
  { id: 'settings', label: 'Settings', icon: Settings },
]

export function App() {
  const [activeTab, setActiveTab] = useState('overview')
  const [selectedProjectId, setSelectedProjectId] = useState('')
  const [health, setHealth] = useState<{ version?: string; os?: { system: string } }>({})

  useEffect(() => {
    fetch('/api/health')
      .then((r) => r.json())
      .then(setHealth)
      .catch(() => {})
    api.listProjects().then((p) => {
      if (p[0]) setSelectedProjectId(p[0].id)
    }).catch(() => {})
  }, [])

  return (
    <div className="min-h-screen bg-[#070c18] text-slate-100 flex">
      {/* Sidebar */}
      <aside className="w-60 shrink-0 bg-[#0b1222] border-r border-slate-800/90 flex flex-col">
        <div className="p-4 border-b border-slate-800/90 flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-sky-500/15 border border-sky-500/40 flex items-center justify-center">
            <Shield className="w-4 h-4 text-sky-400" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wide text-slate-100">AegisScope</div>
            <div className="text-[10px] text-slate-400">Attack Surface Platform</div>
          </div>
        </div>

        <nav className="flex-1 p-2.5 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            const active = activeTab === item.id
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-xs font-medium transition ${
                  active
                    ? 'bg-sky-950/60 text-sky-300 border border-sky-700/50'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/40'
                }`}
              >
                <Icon className="w-4 h-4" />
                {item.label}
              </button>
            )
          })}
        </nav>

        <div className="p-3 border-t border-slate-800/90 space-y-2 text-[11px] text-slate-500">
          <button
            onClick={() => api.emergencyStop()}
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded bg-red-900/70 hover:bg-red-700 border border-red-700/60 text-red-100 text-xs font-semibold transition"
          >
            <OctagonX className="w-3.5 h-3.5" /> Emergency Stop All
          </button>
          <div className="flex items-center justify-between px-1">
            <span>v{health.version || '1.0.0'}</span>
            <span>{health.os?.system || 'Local'} (127.0.0.1)</span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 min-w-0 p-6 overflow-y-auto">
        <div className="max-w-7xl mx-auto">
          {activeTab === 'overview' && <OverviewPage onNavigate={setActiveTab} />}
          {activeTab === 'projects' && (
            <ProjectsPage selectedProjectId={selectedProjectId} onSelectProject={setSelectedProjectId} />
          )}
          {activeTab === 'new-scan' && (
            <NewScanPage
              selectedProjectId={selectedProjectId}
              onSelectProject={setSelectedProjectId}
              onLaunched={() => setActiveTab('live-scanner')}
            />
          )}
          {activeTab === 'live-scanner' && <LiveScannerPage />}
          {activeTab === 'assets' && (
            <AssetsPage selectedProjectId={selectedProjectId} onSelectProject={setSelectedProjectId} />
          )}
          {activeTab === 'vulnerabilities' && <VulnerabilitiesPage selectedProjectId={selectedProjectId} />}
          {activeTab === 'tools' && <ToolManagerPage />}
          {activeTab === 'settings' && <SettingsPage />}
        </div>
      </main>
    </div>
  )
}

export default App
