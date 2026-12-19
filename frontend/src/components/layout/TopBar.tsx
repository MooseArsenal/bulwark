'use client'

import { usePathname } from 'next/navigation'
import { Search, Shield } from 'lucide-react'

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
        background: 'linear-gradient(180deg, rgba(247,243,235,0.96), rgba(236,231,218,0.9))',
        backdropFilter: 'saturate(1.15) blur(8px)',
        WebkitBackdropFilter: 'saturate(1.15) blur(8px)',
        borderBottom: '1px solid #B4A788',
        boxShadow: '0 1px 0 rgba(255,255,255,0.5) inset, 0 6px 18px -14px rgba(58,46,30,0.5)',
      }}
    >
      <div>
        <h1 className="text-base font-semibold" style={{ color: '#20261E', fontFamily: 'var(--display)' }}>
          {meta.title}
        </h1>
        {meta.sub && (
          <p className="text-xs mt-0.5" style={{ color: '#79806F' }}>
            {meta.sub}
          </p>
        )}
      </div>

      <div className="flex items-center gap-3">
        {/* Search */}
        <div
          className="flex items-center gap-2 rounded-md px-3 py-1.5"
          style={{ background: '#F7F3EB', border: '0.5px solid #CBBFA4' }}
        >
          <Search className="h-3.5 w-3.5" style={{ color: '#79806F' }} />
          <input
            placeholder="Search findings..."
            className="w-36 bg-transparent text-xs outline-none placeholder:text-[#79806F]"
            style={{ color: '#20261E' }}
          />
          <kbd
            className="rounded px-1 text-[10px]"
            style={{ background: '#DED6C0', color: '#79806F', border: '0.5px solid #CBBFA4' }}
          >
            ⌘K
          </kbd>
        </div>

        {/* Shield status indicator */}
        <div
          className="flex items-center gap-1.5 rounded-md px-2.5 py-1.5"
          style={{ background: '#DDECDF', border: '0.5px solid #3E7A5A' }}
        >
          <Shield className="h-3.5 w-3.5" style={{ color: '#3E7A5A' }} />
          <span className="text-xs font-medium" style={{ color: '#3E7A5A' }}>
            Defended
          </span>
        </div>
      </div>
    </header>
  )
}
