import { useMemo, useState } from 'react'

interface GraphNode {
  id: string
  label: string
  type: string
  verification_status: string
  severity?: string
}

interface GraphEdge {
  id: string
  source: string
  target: string
  relation: string
}

const COLUMN_ORDER = ['domain', 'subdomain', 'ip', 'cloud_resource', 'service', 'web_app', 'finding']

const NODE_COLORS: Record<string, string> = {
  domain: '#38bdf8',
  subdomain: '#818cf8',
  ip: '#2dd4bf',
  cloud_resource: '#a78bfa',
  service: '#fbbf24',
  web_app: '#34d399',
  finding: '#f87171',
}

export function AssetGraph({ nodes, edges }: { nodes: GraphNode[]; edges: GraphEdge[] }) {
  const [selectedId, setSelectedId] = useState<string | null>(null)

  const layout = useMemo(() => {
    const byType: Record<string, GraphNode[]> = {}
    COLUMN_ORDER.forEach((t) => (byType[t] = []))
    nodes.forEach((n) => {
      const bucket = byType[n.type] ? n.type : 'domain'
      byType[bucket].push(n)
    })

    const activeCols = COLUMN_ORDER.filter((t) => byType[t].length > 0)
    const colWidth = 220
    const rowHeight = 64
    const positions: Record<string, { x: number; y: number; node: GraphNode }> = {}

    let maxRows = 1
    activeCols.forEach((col, colIdx) => {
      const items = byType[col].slice(0, 18)
      maxRows = Math.max(maxRows, items.length)
      items.forEach((node, rowIdx) => {
        positions[node.id] = {
          x: 40 + colIdx * colWidth,
          y: 52 + rowIdx * rowHeight,
          node,
        }
      })
    })

    const width = Math.max(760, activeCols.length * colWidth + 60)
    const height = Math.max(320, maxRows * rowHeight + 80)
    return { positions, activeCols, colWidth, width, height }
  }, [nodes])

  const selected = selectedId ? layout.positions[selectedId]?.node : null

  if (!nodes.length) {
    return (
      <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-8 text-center text-sm text-slate-400">
        No asset relationship graph nodes recorded for this project yet. Run an assessment or passive discovery to populate the topology.
      </div>
    )
  }

  return (
    <div className="bg-[#0b1222] border border-slate-800 rounded-lg p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
        <span>Attack Surface Relationship Graph (Domain → Subdomain → IP / Cloud → Service → Web App → Finding)</span>
        <div className="flex flex-wrap gap-3">
          {layout.activeCols.map((t) => (
            <span key={t} className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: NODE_COLORS[t] || '#94a3b8' }} />
              <span className="capitalize">{t.replace('_', ' ')}</span>
            </span>
          ))}
        </div>
      </div>

      <div className="overflow-auto border border-slate-800/80 rounded bg-[#070c18]">
        <svg width={layout.width} height={layout.height} className="block">
          {layout.activeCols.map((col, idx) => (
            <text
              key={col}
              x={40 + idx * layout.colWidth + 78}
              y={26}
              textAnchor="middle"
              fill="#64748b"
              fontSize="11"
              fontWeight="600"
            >
              {col.replace('_', ' ').toUpperCase()}
            </text>
          ))}

          {edges.map((e) => {
            const src = layout.positions[e.source]
            const dst = layout.positions[e.target]
            if (!src || !dst) return null
            const highlight = selectedId && (e.source === selectedId || e.target === selectedId)
            return (
              <line
                key={e.id}
                x1={src.x + 156}
                y1={src.y + 20}
                x2={dst.x}
                y2={dst.y + 20}
                stroke={highlight ? '#38bdf8' : '#1e293b'}
                strokeWidth={highlight ? 2 : 1.2}
                strokeDasharray={src.node.verification_status === 'unverified' ? '4 3' : undefined}
              />
            )
          })}

          {Object.values(layout.positions).map(({ x, y, node }) => {
            const color = NODE_COLORS[node.type] || '#94a3b8'
            const isSel = node.id === selectedId
            const shortLabel = node.label.length > 22 ? node.label.slice(0, 20) + '…' : node.label
            return (
              <g key={node.id} onClick={() => setSelectedId(node.id)} className="cursor-pointer">
                <rect
                  x={x}
                  y={y}
                  width={156}
                  height={40}
                  rx={6}
                  fill="#0f172a"
                  stroke={isSel ? '#38bdf8' : color}
                  strokeWidth={isSel ? 2 : 1}
                  opacity={node.verification_status === 'unverified' ? 0.72 : 1}
                />
                <circle cx={x + 12} cy={y + 20} r={4} fill={color} />
                <text x={x + 22} y={y + 18} fill="#f1f5f9" fontSize="11" fontWeight="600">
                  {shortLabel}
                </text>
                <text x={x + 22} y={y + 31} fill="#94a3b8" fontSize="9.5">
                  {node.verification_status}
                </text>
              </g>
            )
          })}
        </svg>
      </div>

      {selected && (
        <div className="text-xs bg-slate-900/90 border border-slate-700/70 rounded p-3 flex flex-wrap gap-4">
          <span><strong className="text-slate-300">Selected:</strong> {selected.label}</span>
          <span><strong className="text-slate-300">Type:</strong> {selected.type}</span>
          <span><strong className="text-slate-300">Status:</strong> {selected.verification_status}</span>
          {selected.severity && <span><strong className="text-slate-300">Severity:</strong> {selected.severity}</span>}
        </div>
      )}
    </div>
  )
}
