'use client'
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useSearchParams } from 'next/navigation'
import { api } from '@/lib/api'
import { CheckSquare, ChevronDown, ChevronUp } from 'lucide-react'
import { severityChip, tint } from '@/lib/utils'

const FRAMEWORKS = [
  { id:'pci_dss',   label:'PCI-DSS v4.0',     color:'var(--azure)' },
  { id:'iso_27001', label:'ISO 27001:2022',   color:'var(--good)' },
  { id:'nist_csf',  label:'NIST CSF 2.0',     color:'var(--warn)' },
  { id:'cis_v8',    label:'CIS Controls v8',  color:'var(--brass)' },
]

function ControlRow({ control, name, findings }: { control: string; name?: string; findings: any[] }) {
  const [open, setOpen] = useState(false)
  return (
    <div className="rounded-lg overflow-hidden" style={{ border:'0.5px solid var(--line)' }}>
      <button className="w-full flex items-center gap-3 px-4 py-2.5 text-left"
        style={{ background:'var(--surface)' }} onClick={() => setOpen(o => !o)}>
        <span className="text-xs font-mono font-medium rounded px-1.5 py-0.5 shrink-0"
          style={{ background:'var(--line)', color:'var(--ink-faint)' }}>{control}</span>
        <span className="text-xs flex-1 truncate" style={{ color:'var(--ink-soft)' }}>
          {name && name !== control ? name : `${findings.length} finding${findings.length !== 1 ? 's' : ''}`}
        </span>
        <span className="text-xs shrink-0" style={{ color:'var(--ink-faint)' }}>{findings.length}</span>
        {open ? <ChevronUp className="h-3.5 w-3.5 shrink-0" style={{ color:'var(--ink-faint)' }} />
              : <ChevronDown className="h-3.5 w-3.5 shrink-0" style={{ color:'var(--ink-faint)' }} />}
      </button>
      {open && findings.map((f, i) => (
        <div key={i} className="flex items-center gap-3 px-4 py-2"
          style={{ background:'var(--ground)', borderTop:'0.5px solid var(--line)' }}>
          <span className="text-xs rounded-full px-2 py-0.5 shrink-0"
            style={severityChip(f.severity)}>
            {f.severity}
          </span>
          <p className="text-xs" style={{ color:'var(--ink-soft)' }}>{f.title}</p>
        </div>
      ))}
    </div>
  )
}

export default function CompliancePage() {
  const params = useSearchParams()
  const scanId = params.get('scan')
  const [selectedScan, setSelectedScan] = useState(scanId ?? '')
  const [activeFramework, setActiveFramework] = useState('pci_dss')

  const { data: scans } = useQuery({
    queryKey:['scans-completed'],
    queryFn: () => api.get('/api/scans?limit=20&status=completed').then(r => r.data),
    enabled: !scanId,
  })
  const effectiveScan = selectedScan || (scans?.[0]?.id ?? '')
  const { data: report, isLoading } = useQuery({
    queryKey:['compliance', effectiveScan],
    queryFn: () => api.get(`/api/compliance/scan/${effectiveScan}`).then(r => r.data),
    enabled: !!effectiveScan,
  })

  const fw = FRAMEWORKS.find(f => f.id === activeFramework)!
  const data = report?.[activeFramework] ?? []

  return (
    <div className="space-y-5 animate-fade-in">
      <div className="flex items-center justify-between flex-wrap gap-3">
        <div>
          <h1 className="text-lg font-semibold flex items-center gap-2" style={{ color:'var(--ink)' }}>
            <CheckSquare className="h-5 w-5" style={{ color:'var(--good)' }} /> Compliance
          </h1>
          <p className="text-sm mt-0.5" style={{ color:'var(--ink-faint)' }}>PCI-DSS · ISO 27001 · NIST CSF mapping</p>
        </div>
        {!scanId && scans && (
          <select value={selectedScan} onChange={e => setSelectedScan(e.target.value)}
            className="rounded-lg px-3 py-2 text-sm outline-none"
            style={{ background:'var(--surface)', border:'0.5px solid var(--line)', color:'var(--ink)' }}>
            <option value="">Select a scan</option>
            {scans.map((s: any) => <option key={s.id} value={s.id}>{s.target}</option>)}
          </select>
        )}
      </div>

      {!effectiveScan ? (
        <div className="flex h-64 items-center justify-center rounded-lg"
          style={{ background:'var(--surface)', border:'0.5px solid var(--line)' }}>
          <p className="text-sm" style={{ color:'var(--ink-faint)' }}>Select a completed scan</p>
        </div>
      ) : (
        <>
          {/* Framework tabs */}
          <div className="flex gap-2">
            {FRAMEWORKS.map(f => (
              <button key={f.id} onClick={() => setActiveFramework(f.id)}
                className="rounded-lg px-4 py-2 text-xs font-medium transition-colors"
                style={{
                  background: activeFramework === f.id ? tint(f.color, 13) : 'var(--surface)',
                  color: activeFramework === f.id ? f.color : 'var(--ink-faint)',
                  border: `0.5px solid ${activeFramework === f.id ? tint(f.color, 27) : 'var(--line)'}`,
                }}>
                {f.label}
              </button>
            ))}
          </div>

          {/* Summary */}
          {report && (
            <div className="rounded-lg p-4 flex items-center gap-4"
              style={{ background:'var(--surface)', border:`0.5px solid ${tint(fw.color, 27)}` }}>
              <div>
                <p className="text-2xl font-bold" style={{ color:fw.color }}>
                  {report[`${activeFramework}_controls_hit`] ?? data.length}
                </p>
                <p className="text-xs" style={{ color:'var(--ink-faint)' }}>controls relevant</p>
              </div>
              <div className="w-px h-10 self-center" style={{ background:'var(--line)' }} />
              <p className="text-xs" style={{ color:'var(--ink-faint)' }}>
                Findings mapped to {fw.label} controls based on CWE identifiers
              </p>
            </div>
          )}

          {/* Disclaimer */}
          {report?.disclaimer && (
            <div className="rounded-lg p-3 flex items-start gap-2.5"
              style={{ background:'var(--warn-wash)', border:'0.5px solid var(--warn)' }}>
              <span className="text-sm shrink-0" style={{ color:'var(--warn)' }}>&#9888;</span>
              <p className="text-xs leading-relaxed" style={{ color:'var(--ink-soft)' }}>
                {report.disclaimer}
              </p>
            </div>
          )}

          {/* Controls */}
          {isLoading ? (
            Array.from({ length: 4 }).map((_, i) => (
              <div key={i} className="h-12 rounded-lg animate-pulse" style={{ background:'var(--surface)' }} />
            ))
          ) : data.length === 0 ? (
            <div className="flex h-40 items-center justify-center rounded-lg"
              style={{ background:'var(--surface)', border:'0.5px solid var(--line)' }}>
              <p className="text-sm" style={{ color:'var(--line-strong)' }}>No findings mapped to {fw.label}</p>
            </div>
          ) : (
            <div className="space-y-2">
              {data.map((item: any) => (
                <ControlRow key={item.control} control={item.control} name={item.name} findings={item.findings} />
              ))}
            </div>
          )}
        </>
      )}
    </div>
  )
}
