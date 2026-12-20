'use client'

import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { toast } from 'sonner'
import { Zap, Filter, ExternalLink } from 'lucide-react'
import { severityChip, severityInk, formatRelative, tint } from '@/lib/utils'

const SEV_LIST = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const STATUS_LIST = ['open', 'triaged', 'in_progress', 'fixed', 'false_positive', 'accepted_risk']

const STATUS_COLOR: Record<string, string> = {
  open:'var(--crit)', triaged:'var(--warn)', in_progress:'var(--azure)',
  fixed:'var(--good)', false_positive:'var(--ink-faint)', accepted_risk:'var(--ink-faint)',
}

export default function FindingsPage() {
  const qc = useQueryClient()
  const [sevFilter, setSevFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('all')
  const [kevOnly, setKevOnly] = useState(false)

  const params = new URLSearchParams()
  if (sevFilter !== 'all') params.set('severity', sevFilter)
  if (statusFilter !== 'all') params.set('status', statusFilter)
  if (kevOnly) params.set('kev_only', 'true')
  params.set('limit', '100')

  const { data: findings, isLoading } = useQuery({
    queryKey: ['findings', sevFilter, statusFilter, kevOnly],
    queryFn: () => api.get(`/api/findings?${params}`).then(r => r.data),
  })

  const { data: stats } = useQuery({
    queryKey: ['findings-stats'],
    queryFn: () => api.get('/api/findings/stats').then(r => r.data),
  })

  const updateStatus = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api.patch(`/api/findings/${id}`, { status }),
    onSuccess: () => {
      toast.success('Finding updated')
      qc.invalidateQueries({ queryKey: ['findings'] })
      qc.invalidateQueries({ queryKey: ['findings-stats'] })
    },
  })

  return (
    <div className="space-y-5 animate-fade-in">

      {/* Header + stats */}
      <div className="flex items-start justify-between flex-wrap gap-4">
        <div>
          <h1 className="text-lg font-semibold flex items-center gap-2" style={{ color: 'var(--ink)' }}>
            <Zap className="h-5 w-5" style={{ color: 'var(--accent)' }} />
            Findings
          </h1>
          <p className="text-sm mt-0.5" style={{ color: 'var(--ink-faint)' }}>
            {stats?.total ?? 0} total · {stats?.open_count ?? 0} open · {stats?.kev_count ?? 0} CISA KEV
          </p>
        </div>
        <div className="flex gap-3">
          {SEV_LIST.map(s => (
            <div key={s} className="text-center">
              <p className="text-lg font-bold" style={{ color: severityInk(s) }}>
                {stats?.by_severity?.[s] ?? 0}
              </p>
              <p className="text-xs" style={{ color: 'var(--ink-faint)' }}>{s[0]}</p>
            </div>
          ))}
        </div>
      </div>

      {/* Filters */}
      <div className="flex items-center gap-3 flex-wrap rounded-lg px-4 py-3"
        style={{ background: 'var(--surface)', border: '0.5px solid var(--line)' }}>
        <Filter className="h-3.5 w-3.5 shrink-0" style={{ color: 'var(--ink-faint)' }} />
        <div className="flex gap-1.5 flex-wrap">
          {['all', ...SEV_LIST].map(s => (
            <button key={s} onClick={() => setSevFilter(s)}
              className="rounded-full px-2.5 py-0.5 text-xs capitalize transition-colors"
              style={{
                background: sevFilter === s ? 'var(--accent)' : 'transparent',
                color: sevFilter === s ? 'var(--surface)' : 'var(--ink-faint)',
                border: `0.5px solid ${sevFilter === s ? 'var(--accent)' : 'var(--line-strong)'}`,
              }}>
              {s}
            </button>
          ))}
        </div>
        <div className="w-px h-4" style={{ background: 'var(--line)' }} />
        <select
          value={statusFilter}
          onChange={e => setStatusFilter(e.target.value)}
          className="text-xs rounded-md px-2 py-1 outline-none"
          style={{ background: 'var(--ground)', border: '0.5px solid var(--line)', color: 'var(--ink-faint)' }}
        >
          <option value="all">All statuses</option>
          {STATUS_LIST.map(s => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
        </select>
        <button
          onClick={() => setKevOnly(!kevOnly)}
          className="flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs transition-colors"
          style={{
            background: kevOnly ? 'var(--crit-wash)' : 'transparent',
            color: kevOnly ? 'var(--crit)' : 'var(--ink-faint)',
            border: `0.5px solid ${kevOnly ? 'var(--crit)' : 'var(--line-strong)'}`,
          }}>
          CISA KEV only
        </button>
      </div>

      {/* Findings list */}
      <div className="rounded-lg overflow-hidden" style={{ border: '0.5px solid var(--line)' }}>
        {isLoading ? (
          Array.from({ length: 8 }).map((_, i) => (
            <div key={i} className="h-16 animate-pulse" style={{ background: 'var(--surface)', borderTop: i > 0 ? '0.5px solid var(--line)' : undefined }} />
          ))
        ) : (findings ?? []).length === 0 ? (
          <div className="flex flex-col items-center py-16 gap-2" style={{ background: 'var(--surface)' }}>
            <Zap className="h-8 w-8" style={{ color: 'var(--line-strong)' }} />
            <p className="text-sm" style={{ color: 'var(--ink-faint)' }}>No findings match your filters</p>
          </div>
        ) : (
          (findings ?? []).map((f: any, i: number) => (
            <div key={f.id}
              className="flex items-start gap-3 px-4 py-3"
              style={{ background: 'var(--surface)', borderTop: i > 0 ? '0.5px solid var(--line)' : undefined }}>

              {/* Severity badge */}
              <span className="text-xs font-medium rounded-full px-2 py-0.5 shrink-0 mt-0.5"
                style={severityChip(f.severity)}>
                {f.severity}
              </span>

              {/* Content */}
              <div className="flex-1 min-w-0">
                <div className="flex items-start justify-between gap-2 flex-wrap">
                  <p className="text-sm font-medium" style={{ color: 'var(--ink)' }}>{f.title}</p>
                  <div className="flex items-center gap-2 shrink-0">
                    {f.is_in_kev && (
                      <span className="text-xs font-medium rounded px-1.5 py-0.5"
                        style={severityChip('CRITICAL')}>KEV</span>
                    )}
                    {f.cvss_score > 0 && (
                      <span className="text-xs" style={{ color: 'var(--ink-faint)' }}>
                        CVSS {f.cvss_score.toFixed(1)}
                      </span>
                    )}
                    {f.cve_id?.startsWith('CVE-') && (
                      <a href={`https://nvd.nist.gov/vuln/detail/${f.cve_id}`}
                        target="_blank" rel="noopener noreferrer">
                        <ExternalLink className="h-3.5 w-3.5" style={{ color: 'var(--ink-faint)' }} />
                      </a>
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-3 mt-1 flex-wrap">
                  <span className="text-xs" style={{ color: 'var(--ink-faint)' }}>{f.source}</span>
                  {f.owasp_category && (
                    <span className="text-xs" style={{ color: 'var(--ink-faint)' }}>{f.owasp_category}</span>
                  )}
                  <span className="text-xs" style={{ color: 'var(--line-strong)' }}>{formatRelative(f.first_seen)}</span>
                </div>
              </div>

              {/* Status selector */}
              <select
                value={f.status}
                onChange={e => updateStatus.mutate({ id: f.id, status: e.target.value })}
                className="text-xs rounded-md px-2 py-1 outline-none shrink-0"
                style={{
                  background: 'var(--ground)',
                  border: `0.5px solid ${tint(STATUS_COLOR[f.status] ?? 'var(--line)', 27)}`,
                  color: STATUS_COLOR[f.status] ?? 'var(--ink-faint)',
                }}>
                {STATUS_LIST.map(s => (
                  <option key={s} value={s}>{s.replace(/_/g, ' ')}</option>
                ))}
              </select>
            </div>
          ))
        )}
      </div>
    </div>
  )
}
