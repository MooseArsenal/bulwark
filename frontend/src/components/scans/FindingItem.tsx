import { ExternalLink } from 'lucide-react'
import { severityChip } from '@/lib/utils'

/** One finding in a scan's list. Shared by a real scan and the sample scan,
    so the sample shows exactly what a real result looks like. */
export function FindingItem({ finding: f, first }: { finding: any; first: boolean }) {
  return (
    <div
      className="flex items-start gap-3 px-4 py-3 transition-colors hover-wash"
      style={{ background: 'var(--surface)', borderTop: first ? undefined : '0.5px solid var(--line)' }}>
      <span className="text-xs font-medium rounded-full px-2 py-0.5 shrink-0 mt-0.5"
        style={severityChip(f.severity)}>
        {f.severity}
      </span>
      <div className="flex-1 min-w-0">
        <p className="text-sm font-medium" style={{ color: 'var(--ink)' }}>{f.title}</p>
        {f.description && (
          <p className="text-xs mt-0.5 line-clamp-2" style={{ color: 'var(--ink-faint)' }}>
            {f.description}
          </p>
        )}
        <div className="flex items-center gap-3 mt-1.5 flex-wrap">
          {f.cvss_score > 0 && (
            <span className="text-xs" style={{ color: 'var(--ink-faint)' }}>
              CVSS {f.cvss_score.toFixed(1)}
            </span>
          )}
          {f.is_in_kev && (
            <span className="text-xs font-medium rounded px-1.5 py-0.5"
              style={severityChip('CRITICAL')}>
              CISA KEV
            </span>
          )}
          {f.owasp_category && (
            <span className="text-xs" style={{ color: 'var(--ink-faint)' }}>
              {f.owasp_category}
            </span>
          )}
          <span className="text-xs" style={{ color: 'var(--line-strong)' }}>{f.source}</span>
        </div>
        {f.remediation && (
          <p className="text-xs mt-2 rounded px-2 py-1.5"
            style={{ background: 'var(--ground)', color: 'var(--ink-faint)', border: '0.5px solid var(--line)' }}>
            {f.remediation}
          </p>
        )}
      </div>
      {f.cve_id?.startsWith('CVE-') && (
        <a href={`https://nvd.nist.gov/vuln/detail/${f.cve_id}`}
          target="_blank" rel="noopener noreferrer" className="shrink-0 mt-0.5"
          aria-label={`${f.cve_id} on the National Vulnerability Database`}>
          <ExternalLink className="h-3.5 w-3.5" style={{ color: 'var(--ink-faint)' }} />
        </a>
      )}
    </div>
  )
}
