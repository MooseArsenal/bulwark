'use client'

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'next/navigation'
import { api } from '@/lib/api'
import { ShieldAlert, ChevronDown, ChevronUp, ExternalLink } from 'lucide-react'
import { CHART_TOOLTIP, severityChip, severityColor, severityInk, tint } from '@/lib/utils'
import {
  RadarChart, PolarGrid, PolarAngleAxis, Radar,
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Cell,
} from 'recharts'

function CategoryCard({ cat }: { cat: any }) {
  const [open, setOpen] = useState(false)
  const color = cat.risk ? severityInk(cat.risk) : 'var(--ink-faint)'
  return (
    <div className="rounded-lg overflow-hidden" style={{ border:'0.5px solid var(--line)' }}>
      <button className="w-full flex items-center gap-3 px-4 py-3 text-left transition-colors hover-wash"
        style={{ background:'var(--surface)' }} onClick={() => setOpen(o => !o)}>
        <span className="text-xs font-bold rounded px-1.5 py-0.5"
          style={{ background:tint(color, 13), color }}>
          {cat.code}
        </span>
        <div className="flex-1 min-w-0">
          <p className="text-sm font-medium truncate" style={{ color:'var(--ink)' }}>{cat.name}</p>
          <p className="text-xs line-clamp-1" style={{ color:'var(--ink-faint)' }}>{cat.description}</p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <span className="text-sm font-bold" style={{ color: cat.count > 0 ? color : 'var(--line-strong)' }}>
            {cat.count}
          </span>
          {open ? <ChevronUp className="h-4 w-4" style={{ color:'var(--ink-faint)' }} />
                 : <ChevronDown className="h-4 w-4" style={{ color:'var(--ink-faint)' }} />}
        </div>
      </button>
      {open && (
        <div style={{ background:'var(--ground)', borderTop:'0.5px solid var(--line)' }}>
          {cat.findings.length === 0 ? (
            <p className="px-4 py-3 text-xs" style={{ color:'var(--line-strong)' }}>No findings in this category</p>
          ) : cat.findings.map((f: any, i: number) => (
            <div key={i} className="flex items-center gap-3 px-4 py-2.5"
              style={{ borderTop: i > 0 ? '0.5px solid var(--line)' : undefined }}>
              <span className="text-xs font-medium rounded-full px-2 py-0.5 shrink-0"
                style={severityChip(f.severity)}>
                {f.severity}
              </span>
              <p className="text-xs flex-1 truncate" style={{ color:'var(--ink-soft)' }}>{f.title || f.cve_id}</p>
              {f.cve_id?.startsWith('CVE-') && (
                <a href={`https://nvd.nist.gov/vuln/detail/${f.cve_id}`}
                  target="_blank" rel="noopener noreferrer">
                  <ExternalLink className="h-3.5 w-3.5" style={{ color:'var(--ink-faint)' }} />
                </a>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

export default function OWASPPage() {
  const params = useSearchParams()
  const scanId = params.get('scan')
  const [selectedScan, setSelectedScan] = useState(scanId ?? '')

  const { data: scans } = useQuery({
    queryKey: ['scans-completed'],
    queryFn: () => api.get('/api/scans?limit=20&status=completed').then(r => r.data),
    enabled: !scanId,
  })

  const effectiveScan = selectedScan || (scans?.[0]?.id ?? '')

  const { data: report, isLoading } = useQuery({
    queryKey: ['owasp', effectiveScan],
    queryFn: () => api.get(`/api/owasp/scan/${effectiveScan}`).then(r => r.data),
    enabled: !!effectiveScan,
  })

  const hit = (report?.categories ?? []).filter((c: any) => c.count > 0)
  const clean = (report?.categories ?? []).filter((c: any) => c.count === 0)

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-lg font-semibold flex items-center gap-2" style={{ color:'var(--ink)' }}>
            <ShieldAlert className="h-5 w-5" style={{ color:'var(--accent)' }} /> OWASP Top 10
          </h1>
          <p className="text-sm mt-0.5" style={{ color:'var(--ink-faint)' }}>OWASP Top 10 (2021) classification</p>
        </div>
        {!scanId && scans && (
          <select value={selectedScan} onChange={e => setSelectedScan(e.target.value)}
            className="rounded-lg px-3 py-2 text-sm outline-none"
            style={{ background:'var(--surface)', border:'0.5px solid var(--line)', color:'var(--ink)' }}>
            <option value="">Select a scan</option>
            {scans.map((s: any) => (
              <option key={s.id} value={s.id}>{s.target} — {new Date(s.created_at).toLocaleDateString()}</option>
            ))}
          </select>
        )}
      </div>

      {!effectiveScan ? (
        <div className="flex h-64 items-center justify-center rounded-lg"
          style={{ background:'var(--surface)', border:'0.5px solid var(--line)' }}>
          <p className="text-sm" style={{ color:'var(--ink-faint)' }}>Select a completed scan</p>
        </div>
      ) : isLoading ? (
        <div className="flex h-64 items-center justify-center">
          <div className="h-8 w-8 rounded-full border-2 animate-spin"
            style={{ borderColor:'var(--accent)', borderTopColor:'transparent' }} />
        </div>
      ) : report && (
        <>
          {/* Stats */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {[
              { label:'Total findings', value:report.total_findings, color:'var(--ink)' },
              { label:'Categories hit', value:report.categories_hit, color:'var(--crit)' },
              { label:'Categories clean', value:10-report.categories_hit, color:'var(--good)' },
              { label:'Coverage', value:`${report.categories_hit}/10`, color:'var(--azure)' },
            ].map(({ label, value, color }) => (
              <div key={label} className="rounded-lg p-4"
                style={{ background:'var(--surface)', border:'0.5px solid var(--line)' }}>
                <p className="text-xs mb-1" style={{ color:'var(--ink-faint)' }}>{label}</p>
                <p className="text-2xl font-bold" style={{ color }}>{value}</p>
              </div>
            ))}
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-lg p-5" style={{ background:'var(--surface)', border:'0.5px solid var(--line)' }}>
              <p className="text-sm font-medium mb-3" style={{ color:'var(--ink)' }}>Category radar</p>
              <ResponsiveContainer width="100%" height={280}>
                <RadarChart data={report.radar_data ?? []} cx="50%" cy="50%" outerRadius="70%">
                  <PolarGrid stroke="var(--line)" />
                  <PolarAngleAxis dataKey="name" tick={{ fill:'var(--ink-faint)', fontSize:9 }} />
                  <Radar name="Findings" dataKey="count" stroke="var(--accent)" fill="var(--accent)" fillOpacity={0.2} />
                </RadarChart>
              </ResponsiveContainer>
            </div>
            <div className="rounded-lg p-5" style={{ background:'var(--surface)', border:'0.5px solid var(--line)' }}>
              <p className="text-sm font-medium mb-3" style={{ color:'var(--ink)' }}>Findings by category</p>
              <ResponsiveContainer width="100%" height={280}>
                <BarChart layout="vertical"
                  data={(report.categories ?? []).map((c: any) => ({ name:c.code, count:c.count, risk:c.risk }))}
                  margin={{ left:10, right:20 }}>
                  <XAxis type="number" tick={{ fill:'var(--ink-faint)', fontSize:11 }} axisLine={false} tickLine={false} />
                  <YAxis dataKey="name" type="category" width={34} tick={{ fill:'var(--ink-faint)', fontSize:11 }} axisLine={false} tickLine={false} />
                  <Tooltip {...CHART_TOOLTIP} cursor={{ fill:'var(--hover-wash)' }} />
                  <Bar dataKey="count" name="Findings" radius={[0,4,4,0]} barSize={14}>
                    {(report.categories ?? []).map((c: any, i: number) => (
                      <Cell key={i} fill={severityColor(c.risk)} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Categories with findings */}
          {hit.length > 0 && (
            <div className="space-y-2">
              <p className="text-xs font-medium uppercase tracking-wide" style={{ color:'var(--ink-faint)' }}>
                Categories with findings ({hit.length})
              </p>
              {hit.map((cat: any) => <CategoryCard key={cat.code} cat={cat} />)}
            </div>
          )}

          {/* Clean categories */}
          {clean.length > 0 && (
            <div className="space-y-2">
              <p className="text-xs font-medium uppercase tracking-wide" style={{ color:'var(--line-strong)' }}>
                Clean ({clean.length})
              </p>
              {clean.map((cat: any) => <CategoryCard key={cat.code} cat={cat} />)}
            </div>
          )}
        </>
      )}
    </div>
  )
}
