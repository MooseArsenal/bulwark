'use client'

import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import Link from 'next/link'
import { ChevronLeft, FlaskConical } from 'lucide-react'
import { api } from '@/lib/api'
import { FindingItem } from '@/components/scans/FindingItem'
import { riskColor, severityInk } from '@/lib/utils'

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

function SampleTag() {
  return (
    <span className="text-xs font-medium rounded-full px-2 py-0.5 uppercase tracking-wide"
      style={{ background: 'var(--warn-wash)', color: 'var(--ink)', border: '0.5px solid var(--warn)' }}>
      Sample
    </span>
  )
}

function Breakdown({ title, rows, total }: { title: string; rows: any[]; total: number }) {
  return (
    <div className="rounded-lg p-5" style={{ background: 'var(--surface)', border: '0.5px solid var(--line)' }}>
      <p className="text-sm font-medium mb-3" style={{ color: 'var(--ink)' }}>{title}</p>
      <div className="space-y-2">
        {rows.map((row) => (
          <div key={row.id} className="flex items-center gap-3">
            <span className="text-xs w-44 shrink-0 truncate" style={{ color: 'var(--ink-soft)' }}>{row.name}</span>
            <div className="h-1.5 flex-1 rounded-full overflow-hidden" style={{ background: 'var(--ground)' }}>
              <div className="h-1.5 rounded-full" style={{ width: `${(row.count / total) * 100}%`, background: 'var(--accent)' }} />
            </div>
            <span className="text-xs w-4 text-right" style={{ color: 'var(--ink-faint)' }}>{row.count}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

/** A made-up scan, shown so a new install has something to read before its
    first scan. Nothing here is stored: it comes from /api/sample each time and
    never appears among real scans, findings, reports or counts. */
export default function SampleScanPage() {
  const [sevFilter, setSevFilter] = useState<string>('all')
  const { data, isError } = useQuery({
    queryKey: ['sample-scan'],
    queryFn: () => api.get('/api/sample').then(r => r.data),
    staleTime: Infinity,
  })

  if (isError) {
    return (
      <div className="rounded-lg p-4" style={{ background: 'var(--crit-wash)', border: '0.5px solid var(--crit)' }}>
        <p className="text-sm" style={{ color: 'var(--crit)' }}>The sample could not be loaded.</p>
      </div>
    )
  }
  if (!data) {
    return (
      <div className="flex h-64 items-center justify-center">
        <div className="h-8 w-8 rounded-full border-2 border-t-transparent animate-spin"
          style={{ borderColor: 'var(--accent)', borderTopColor: 'transparent' }} />
      </div>
    )
  }

  const { scan, findings, risk } = data
  const shown = sevFilter === 'all' ? findings : findings.filter((f: any) => f.severity === sevFilter)
  const sum = SEVERITIES
    .filter(sev => (scan.finding_counts?.[sev] ?? 0) > 0 && (risk.weights?.[sev] ?? 0) > 0)
    .map(sev => `${scan.finding_counts[sev]} × ${risk.weights[sev]}`)
    .join(' + ')

  return (
    <div className="space-y-5 animate-fade-in">
      <div>
        <Link href="/dashboard" className="flex items-center gap-1 text-xs mb-3" style={{ color: 'var(--ink-faint)' }}>
          <ChevronLeft className="h-3 w-3" /> Dashboard
        </Link>

        <div role="note" className="flex items-start gap-3 rounded-lg p-4 mb-4"
          style={{ background: 'var(--warn-wash)', border: '0.5px solid var(--warn)' }}>
          <FlaskConical className="h-4 w-4 shrink-0 mt-0.5" style={{ color: 'var(--ink)' }} />
          <p className="text-sm" style={{ color: 'var(--ink)' }}>{data.notice}</p>
        </div>

        <div className="flex items-start justify-between flex-wrap gap-3">
          <div>
            <h1 className="text-lg font-semibold flex items-center gap-2 flex-wrap" style={{ color: 'var(--ink)' }}>
              <SampleTag /> {scan.target}
            </h1>
            <div className="flex items-center gap-3 mt-1 flex-wrap">
              <span className="text-xs rounded-full px-2 py-0.5 capitalize"
                style={{ background: 'var(--line)', color: 'var(--ink-faint)' }}>
                {scan.scan_type}
              </span>
              <span className="text-xs" style={{ color: 'var(--ink-faint)' }}>never run · written for illustration</span>
            </div>
          </div>
          <div className="text-right">
            <p className="text-3xl font-bold" style={{ color: riskColor(scan.risk_score) }}>
              {Math.round(scan.risk_score)}
            </p>
            <p className="text-xs" style={{ color: 'var(--ink-faint)' }}>risk score</p>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        {SEVERITIES.map(sev => (
          <div key={sev} className="rounded-lg p-4" style={{ background: 'var(--surface)', border: '0.5px solid var(--line)' }}>
            <p className="text-xs mb-1" style={{ color: 'var(--ink-faint)' }}>{sev}</p>
            <p className="text-2xl font-bold" style={{ color: severityInk(sev) }}>
              {scan.finding_counts?.[sev] ?? 0}
            </p>
          </div>
        ))}
      </div>

      <div className="rounded-lg p-5" style={{ background: 'var(--surface)', border: '0.5px solid var(--line)' }}>
        <p className="text-sm font-medium mb-1" style={{ color: 'var(--ink)' }}>How the risk score is worked out</p>
        <p className="text-xs" style={{ color: 'var(--ink-faint)' }}>
          {risk.how} Here: {sum} = {risk.raw}
          {risk.raw > 100 ? ', shown as 100' : ''}. Informational entries add nothing.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Breakdown title="By OWASP Top 10 category" rows={data.owasp} total={findings.length} />
        <Breakdown title="By kill chain phase" rows={data.killchain} total={findings.length} />
      </div>

      <div className="rounded-lg overflow-hidden" style={{ border: '0.5px solid var(--line)' }}>
        <div className="flex items-center justify-between flex-wrap gap-2 px-4 py-3"
          style={{ background: 'var(--ground)', borderBottom: '0.5px solid var(--line)' }}>
          <p className="text-sm font-medium" style={{ color: 'var(--ink)' }}>
            Sample findings ({findings.length})
          </p>
          <div className="flex gap-1.5 flex-wrap">
            {['all', ...SEVERITIES].map(s => (
              <button key={s} type="button" onClick={() => setSevFilter(s)} aria-pressed={sevFilter === s}
                className="rounded-full px-2.5 py-0.5 text-xs capitalize transition-colors"
                style={{
                  background: sevFilter === s ? 'var(--accent)' : 'var(--surface)',
                  color: sevFilter === s ? 'var(--on-accent)' : 'var(--ink-faint)',
                }}>
                {s.toLowerCase()}
              </button>
            ))}
          </div>
        </div>
        <div>
          {shown.map((f: any, i: number) => (
            <FindingItem key={f.id} finding={f} first={i === 0} />
          ))}
        </div>
      </div>

      <div className="flex items-center justify-between flex-wrap gap-3 rounded-lg p-5"
        style={{ background: 'var(--surface)', border: '0.5px solid var(--line)' }}>
        <p className="text-sm" style={{ color: 'var(--ink-soft)' }}>
          A scan of your own also gets the kill chain, OWASP and compliance pages, and a PDF report.
        </p>
        <Link href="/dashboard/scans/new" className="text-xs px-3 py-1.5 btn-accent">
          Launch your first scan
        </Link>
      </div>
    </div>
  )
}
