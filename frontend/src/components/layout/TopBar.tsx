'use client'

import { usePathname } from 'next/navigation'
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

export function TopBar() {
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

        {/* Shield status indicator */}
        <div
          className="flex items-center gap-1.5 rounded-md px-2.5 py-1.5"
          style={{ background: 'var(--good-wash)', border: '0.5px solid var(--good)' }}
        >
          <Shield className="h-3.5 w-3.5 text-good" />
          <span className="text-xs font-medium text-good">
            Defended
          </span>
        </div>

        <ThemeToggle />
      </div>
    </header>
  )
}
