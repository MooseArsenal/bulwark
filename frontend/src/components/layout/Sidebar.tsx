'use client'

import Link from 'next/link'
import { usePathname } from 'next/navigation'
import {
  LayoutDashboard, Radar, Target, ShieldAlert,
  FolderOpen, Clock, Bell, FileText, CheckSquare,
  Settings, ChevronRight, Zap, Eye,
} from 'lucide-react'
import { cn } from '@/lib/utils'
import { UserButton } from '@clerk/nextjs'
import { BulwarkMark } from '@/components/brand/BulwarkMark'
import { isClerk } from '@/lib/authMode'
import { UserMenu } from '@/components/auth/UserMenu'

const NAV = [
  { label: 'Dashboard',    href: '/dashboard',            icon: LayoutDashboard },
  { label: 'Scans',        href: '/dashboard/scans',      icon: Radar },
  { label: 'Assets',       href: '/dashboard/assets',     icon: FolderOpen },
  { label: 'Findings',     href: '/dashboard/findings',   icon: Zap },
  { divider: true },
  { label: 'Kill Chain',   href: '/dashboard/killchain',  icon: Target },
  { label: 'OWASP Top 10', href: '/dashboard/owasp',      icon: ShieldAlert },
  { label: 'Compliance',   href: '/dashboard/compliance', icon: CheckSquare },
  { divider: true },
  { label: 'OSINT',        href: '/dashboard/osint',      icon: Eye },
  { label: 'Reports',      href: '/dashboard/reports',    icon: FileText },
  { label: 'Schedules',    href: '/dashboard/schedules',  icon: Clock },
  { label: 'Alerts',       href: '/dashboard/alerts',     icon: Bell },
  { divider: true },
  { label: 'Settings',     href: '/dashboard/settings',   icon: Settings },
]

export function Sidebar() {
  const pathname = usePathname()

  return (
    <aside
      className="flex w-60 flex-col z-10"
      style={{
        background: 'var(--sidebar-bg)',
        backdropFilter: 'saturate(1.1) blur(6px)',
        WebkitBackdropFilter: 'saturate(1.1) blur(6px)',
        borderRight: '1px solid var(--line-strong)',
        boxShadow: '1px 0 0 var(--edge-light) inset',
      }}
    >
      {/* Brand */}
      <div className="flex h-14 items-center gap-3 border-b border-line px-4">
        <BulwarkMark size={32} className="shrink-0 shadow-siege rounded-md" />
        <span
          className="text-sm font-bold text-ink font-display"
          style={{ letterSpacing: '0.14em' }}
        >
          BULWARK
        </span>
      </div>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto py-3 px-2">
        {NAV.map((item, i) => {
          if ('divider' in item) {
            return <div key={i} className="my-2 h-px bg-line" />
          }
          const Icon = item.icon
          const active =
            pathname === item.href ||
            (item.href !== '/dashboard' && pathname.startsWith(item.href))

          return (
            <Link
              key={item.href}
              href={item.href}
              aria-current={active ? 'page' : undefined}
              className={cn(
                'flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors',
                active
                  ? 'bg-accent-weak text-accent-text font-medium'
                  : 'text-ink-faint hover:text-ink-soft hover:bg-surface-2',
              )}
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span className="flex-1">{item.label}</span>
              {active && (
                <ChevronRight className="h-3 w-3 opacity-50" />
              )}
            </Link>
          )
        })}
      </nav>

      {/* Tagline */}
      <div className="px-4 pb-2 pt-1">
        <p className="text-center text-[10px] tracking-widest uppercase text-ink-faint">
          Fortify · Detect · Defend
        </p>
      </div>

      {/* User */}
      <div className="border-t border-line p-3">
        <div className="flex items-center gap-2.5 rounded-md px-2 py-1.5">
          {isClerk ? <UserButton afterSignOutUrl="/sign-in" /> : <UserMenu />}
          <span className="text-xs text-ink-faint">Account</span>
        </div>
      </div>
    </aside>
  )
}
