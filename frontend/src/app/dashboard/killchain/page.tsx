'use client'

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'next/navigation'
import { api } from '@/lib/api'
import { Target, Shield, ChevronDown } from 'lucide-react'
import { CHART_TOOLTIP, severityChip, tint } from '@/lib/utils'
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, Cell, ResponsiveContainer,
} from 'recharts'

const PHASE_ICONS = ['🔍','⚙️','📦','⚡','💾','📡','🎯']
/* Phase heat on the severity scale: five distinct steps. */
function heatColor(pct: number) {
  if (pct >= 80) return 'var(--sev-critical-ink)'
  if (pct >= 60) return 'var(--sev-high-ink)'
  if (pct >= 40) return 'var(--sev-medium-ink)'
  if (pct >= 20) return 'var(--sev-info-ink)'
  return 'var(--line-strong)'
}

export default function KillChainPage() {
  const params = useSearchParams()
  const scanId = params.get('scan')
  const [activePhase, setActivePhase] = useState<string | null>(null)

  const { data: scans } = useQuery({
    queryKey: ['scans-completed'],
    queryFn: () => api.get('/api/scans?limit=20&status=completed').then(r => r.data),
    enabled: !scanId,
  })

  const [selectedScan, setSelectedScan] = useState(scanId ?? '')
  const effectiveScan = selectedScan || (scans?.[0]?.id ?? '')

  const { data: report, isLoading } = useQuery({
    queryKey: ['killchain', effectiveScan],
    queryFn: () => api.get(`/api/killchain/scan/${effectiveScan}`).then(r => r.data),
    enabled: !!effectiveScan,
  })

  const phase = report?.phases?.find((p: any) => p.id === activePhase)

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-lg font-semibold flex items-center gap-2" style={{ color:'var(--ink)' }}>
            <Target className="h-5 w-5" style={{ color:'var(--crit)' }} /> Cyber Kill Chain
          </h1>
          <p className="text-sm mt-0.5" style={{ color:'var(--ink-faint)' }}>Lockheed Martin 7-phase adversary mapping</p>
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
          <p className="text-sm" style={{ color:'var(--ink-faint)' }}>Select a completed scan to view kill chain analysis</p>
        </div>
      ) : isLoading ? (
        <div className="flex h-64 items-center justify-center">
          <div className="h-8 w-8 rounded-full border-2 animate-spin"
            style={{ borderColor:'var(--accent)', borderTopColor:'transparent' }} />
        </div>
      ) : report && (
        <>
          {/* Stat cards */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {[
              { label:'Total findings', value:report.total_findings, color:'var(--ink)' },
              { label:'Exposed phases', value:`${report.exposed_phases}/7`, color:'var(--crit)' },
              { label:'Furthest phase', value:report.highest_phase_name, color:heatColor((report.highest_phase/7)*100) },
              { label:'Clean phases', value:7-report.exposed_phases, color:'var(--good)' },
            ].map(({ label, value, color }) => (
              <div key={label} className="rounded-lg p-4"
                style={{ background:'var(--surface)', border:'0.5px solid var(--line)' }}>
                <p className="text-xs mb-1" style={{ color:'var(--ink-faint)' }}>{label}</p>
                <p className="text-lg font-bold truncate" style={{ color }}>{value}</p>
              </div>
            ))}
          </div>

          {/* Highest phase warning */}
          {report.highest_phase >= 3 && (
            <div className="rounded-lg p-4 flex items-start gap-3"
              style={{ background:'var(--crit-wash)', border:'0.5px solid var(--crit)' }}>
              <Shield className="h-5 w-5 shrink-0 mt-0.5" style={{ color:'var(--crit)' }} />
              <div>
                <p className="text-sm font-medium" style={{ color:'var(--crit)' }}>
                  Attacker progression reaches Phase {report.highest_phase}: {report.highest_phase_name}
                </p>
                <p className="text-xs mt-0.5" style={{ color:'var(--crit)' }}>
                  Remediate earliest exposed phases first to break the kill chain before exploitation.
                </p>
              </div>
            </div>
          )}

          {/* Phase selector */}
          <div className="grid grid-cols-7 gap-2">
            {(report.phases ?? []).map((p: any) => (
              <button key={p.id} onClick={() => setActivePhase(prev => prev === p.id ? null : p.id)}
                className="flex flex-col items-center gap-1 rounded-lg p-3 transition-all text-center"
                style={{
                  background: activePhase === p.id ? 'var(--accent-weak)' : 'var(--surface)',
                  border: `0.5px solid ${activePhase === p.id ? 'var(--accent)' : p.count > 0 ? tint(heatColor(p.heat_pct), 27) : 'var(--line)'}`,
                }}>
                <span className="text-xs" style={{ color:'var(--ink-faint)' }}>Phase {p.phase}</span>
                <span className="text-lg">{PHASE_ICONS[p.phase-1]}</span>
                <span className="text-[10px] font-medium leading-tight" style={{ color:'var(--ink-faint)' }}>{p.name}</span>
                <span className="text-base font-bold" style={{ color: p.count > 0 ? heatColor(p.heat_pct) : 'var(--line-strong)' }}>
                  {p.count}
                </span>
              </button>
            ))}
          </div>

          {/* Phase detail */}
          {phase && (
            <div className="rounded-lg p-5 space-y-4"
              style={{ background:'var(--surface)', border:`0.5px solid ${tint(heatColor(phase.heat_pct), 27)}` }}>
              <div className="flex items-start gap-3">
                <div className="rounded-lg p-2.5 text-xl"
                  style={{ background:tint(heatColor(phase.heat_pct), 8) }}>
                  {PHASE_ICONS[phase.phase-1]}
                </div>
                <div>
                  <p className="text-sm font-semibold" style={{ color:'var(--ink)' }}>
                    Phase {phase.phase} — {phase.name}
                  </p>
                  <p className="text-xs mt-0.5" style={{ color:'var(--ink-faint)' }}>{phase.description}</p>
                </div>
                <span className="ml-auto text-xs rounded-full px-2 py-0.5"
                  style={{ background:tint(heatColor(phase.heat_pct), 13), color:heatColor(phase.heat_pct) }}>
                  Heat {phase.heat_pct}%
                </span>
              </div>
              <div className="rounded-md px-3 py-2.5"
                style={{ background:'var(--accent-weak)', border:'0.5px solid var(--accent-weak-2)' }}>
                <p className="text-xs font-medium mb-0.5" style={{ color:'var(--accent-text)' }}>Defender action</p>
                <p className="text-xs" style={{ color:'var(--ink-soft)' }}>{phase.defender_action}</p>
              </div>
              <div className="space-y-2">
                {phase.findings.map((f: any, i: number) => (
                  <div key={i} className="flex items-center gap-3 rounded-md px-3 py-2"
                    style={{ background:'var(--ground)', border:'0.5px solid var(--line)' }}>
                    <span className="text-xs font-medium rounded-full px-2 py-0.5 shrink-0"
                      style={severityChip(f.severity)}>
                      {f.severity}
                    </span>
                    <p className="text-xs" style={{ color:'var(--ink-soft)' }}>{f.title}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Bar chart */}
          <div className="rounded-lg p-5" style={{ background:'var(--surface)', border:'0.5px solid var(--line)' }}>
            <p className="text-sm font-medium mb-4" style={{ color:'var(--ink)' }}>Findings by phase</p>
            <ResponsiveContainer width="100%" height={200}>
              <BarChart data={report.bar_data ?? []} margin={{ left:0, right:10 }}>
                <XAxis dataKey="phase" tick={{ fill:'var(--ink-faint)', fontSize:10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill:'var(--ink-faint)', fontSize:11 }} axisLine={false} tickLine={false} />
                <Tooltip {...CHART_TOOLTIP} cursor={{ fill:'var(--hover-wash)' }} />
                <Bar dataKey="count" name="Findings" radius={[4,4,0,0]} barSize={28}>
                  {(report.bar_data ?? []).map((entry: any, i: number) => (
                    <Cell key={i} fill={heatColor(entry.heat)} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </>
      )}
    </div>
  )
}
