import { useEffect, useState } from 'react'
import { BookOpen, Search } from 'lucide-react'
import { api } from '../api/client'
import { ToolHelpViewer } from '../components/ToolHelpModal'

const CATEGORIES = [
  'all', 'network', 'web', 'api', 'cloud', 'dns', 'tls', 'reconnaissance', 'active_directory', 'brute_force', 'reporting',
]

export function ToolHelpPage() {
  const [catalog, setCatalog] = useState<Array<{
    name: string
    display_name: string
    category: string
    categories: string[]
    description: string
    subcommands: string[]
    risk_classification: string
    official_repo: string
  }>>([])
  const [selectedTool, setSelectedTool] = useState('nmap')
  const [catFilter, setCatFilter] = useState('all')
  const [search, setSearch] = useState('')

  useEffect(() => {
    api.listHelpCatalog().then((r) => {
      setCatalog(r.tools)
      if (r.tools[0] && !r.tools.some((x) => x.name === selectedTool)) {
        setSelectedTool(r.tools[0].name)
      }
    }).catch(() => {})
  }, [])

  const visible = catalog.filter((t) => {
    const matchCat = catFilter === 'all' || t.category === catFilter || (t.categories || []).includes(catFilter)
    const q = search.trim().toLowerCase()
    const matchQ = !q || t.name.toLowerCase().includes(q) || t.display_name.toLowerCase().includes(q) || t.description.toLowerCase().includes(q)
    return matchCat && matchQ
  })

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-zinc-100">Tool Help &amp; Documentation Terminal</h1>
          <p className="text-xs text-zinc-400">
            Inspect authentic installed `--help`, `-h`, module subcommands, versions, and official references for every integrated tool without running any scan.
          </p>
        </div>
        <div className="relative w-64">
          <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-2.5 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter tools..."
            className="w-full pl-8 pr-3 py-2 rounded bg-[#0A0A0A] border border-zinc-800 text-xs text-zinc-100 focus:border-cyan-500 outline-none"
          />
        </div>
      </div>

      <div className="flex flex-wrap gap-1.5">
        {CATEGORIES.map((cat) => (
          <button
            key={cat}
            onClick={() => setCatFilter(cat)}
            className={`px-2.5 py-1 rounded border text-[11px] uppercase tracking-wide ${
              catFilter === cat
                ? 'bg-cyan-950/60 border-cyan-500 text-cyan-300 font-semibold'
                : 'bg-[#0A0A0A] border-zinc-800 text-zinc-400 hover:text-zinc-200'
            }`}
          >
            {cat.replace('_', ' ')}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-4 bg-[#0A0A0A] border border-zinc-800/90 rounded-lg p-3 space-y-1.5 max-h-[680px] overflow-auto">
          <div className="flex items-center gap-1.5 px-1 pb-2 border-b border-zinc-800 text-xs font-semibold text-zinc-300">
            <BookOpen className="w-3.5 h-3.5 text-cyan-400" /> Integrated Tools ({visible.length})
          </div>
          {visible.map((t) => (
            <button
              key={t.name}
              onClick={() => setSelectedTool(t.name)}
              className={`w-full text-left p-2.5 rounded border text-xs transition ${
                selectedTool === t.name
                  ? 'bg-cyan-950/35 border-cyan-500 text-zinc-100'
                  : 'bg-[#050505] border-zinc-800/80 text-zinc-400 hover:text-zinc-200 hover:border-zinc-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-zinc-100">{t.display_name}</span>
                <span className="px-1.5 py-0.5 rounded bg-black border border-zinc-800 text-[10px] uppercase text-cyan-400">
                  {t.category.replace('_', ' ')}
                </span>
              </div>
              <div className="text-[11px] text-zinc-500 mt-0.5 line-clamp-2">{t.description}</div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-8">
          <ToolHelpViewer toolName={selectedTool} />
        </div>
      </div>
    </div>
  )
}
