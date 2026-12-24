'use client'

import { usePathname } from 'next/navigation'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Search, Shield } from 'lucide-react'
import { ThemeToggle } from '@/components/layout/ThemeToggle'

const PAGE_TITLES: Record<string, { title: string; sub: string }> = {
  '/dashboard':            { title: 'Dashboard',    sub: 'Security posture overview' },
  '/dashboard/scans':      { title: 'Scans',        sub: 'Active and historical scans' },
  '/dashboard/assets':     { title: 'Assets',       sub: 'Target inventory' },
  '/dashboard/findings':   { title: 'Findings',     sub: 'All vulnerability findings' },
  '/dashboard/killchain':  { title: 'Kill Chain',   sub: 'Lockheed Martin 7-phase mapping' },
  '/dashboard/owasp':      { title: 'OWASP Top 10', sub: 'OWASP 2021 category assessment' },
  '/dashboard/compliance': { title: 'Compliance',   sub: 'PCI-DSS · ISO 27001 · NIST CSF' },
  '/dashboard/osint':      { title: 'OSINT',        sub: 'Passive reconnaissance data' },
  '/dashboard/reports':    { title: 'Reports',      sub: 'PDF and structured exports' },
  '/dashboard/schedules':  { title: 'Schedules',    sub: 'Recurring scan automation' },
  '/dashboard/alerts':     { title: 'Alerts',       sub: 'Notification configuration' },
  '/dashboard/settings':   { title: 'Settings',     sub: 'Organisation and billing' },
}

/* What the scans actually support saying. The badge used to read "Defended"
   always, including on an install that had never scanned anything. */
function usePosture(): { label: string; tone: 'good' | 'crit' | 'none' } {
  const { data: scans } = useQuery({
    queryKey: ['scans-recent'],
    queryFn: () => api.get('/api/scans?limit=8').then(r => r.data),
  })
  const { data: critical } = useQuery({
    queryKey: ['findings-critical'],
    queryFn: () => api.get('/api/findings?severity=CRITICAL&limit=5').then(r => r.data),
  })
  if (!Array.isArray(scans) || !Array.isArray(critical)) return { label: '', tone: 'none' }
  if (critical.length > 0) return { label: 'Critical findings open', tone: 'crit' }
  if (scans.some((s: any) => s.status === 'completed')) return { label: 'No critical findings', tone: 'good' }
  return { label: 'Not scanned yet', tone: 'none' }
}

export function TopBar() {
  const posture = usePosture()
  const pathname = usePathname()
  const base = '/' + pathname.split('/').slice(1, 3).join('/')
  const meta = PAGE_TITLES[base] ?? { title: 'Bulwark', sub: '' }

  return (
    <header
      className="flex h-14 items-center justify-between px-6 sticky top-0 z-20"
      style={{
        background: 'var(--topbar-bg)',
        backdropFilter: 'saturate(1.15) blur(8px)',
        WebkitBackdropFilter: 'saturate(1.15) blur(8px)',
        borderBottom: '1px solid var(--line-strong)',
        boxShadow: '0 1px 0 var(--edge-light) inset, var(--shadow)',
      }}
    >
      <div>
        <h1 className="text-base font-semibold text-ink font-display">
          {meta.title}
        </h1>
        {meta.sub && (
          <p className="text-xs mt-0.5 text-ink-faint">
            {meta.sub}
          </p>
        )}
      </div>

      <div className="flex items-center gap-3">
        {/* Search */}
        <div className="flex items-center gap-2 rounded-md border border-line bg-field px-3 py-1.5">
          <Search className="h-3.5 w-3.5 text-ink-faint" />
          <input
            placeholder="Search findings..."
            className="w-36 bg-transparent text-xs text-ink outline-none placeholder:text-ink-faint"
          />
          <kbd className="rounded border border-line bg-ground px-1 text-[10px] text-ink-faint">
            ⌘K
          </kbd>
        </div>

        {/* Posture, from the scans. Blank until both answers are in. */}
        {posture.label && (
          <div
            className="flex items-center gap-1.5 rounded-md px-2.5 py-1.5"
            style={{
              background: posture.tone === 'good' ? 'var(--good-wash)' : posture.tone === 'crit' ? 'var(--crit-wash)' : 'var(--surface)',
              border: `0.5px solid ${posture.tone === 'good' ? 'var(--good)' : posture.tone === 'crit' ? 'var(--crit)' : 'var(--line-strong)'}`,
              color: posture.tone === 'good' ? 'var(--good)' : posture.tone === 'crit' ? 'var(--crit)' : 'var(--ink-faint)',
            }}
          >
            <Shield className="h-3.5 w-3.5" />
            <span className="text-xs font-medium">{posture.label}</span>
          </div>
        )}

        <ThemeToggle />
      </div>
    </header>
  )
}
