'use client'

import Link from 'next/link'
import { usePathname } from 'next/navigation'
import {
  LayoutDashboard, Radar, Target, Shield, ShieldAlert,
  FolderOpen, Clock, Bell, FileText, CheckSquare,
  Settings, ChevronRight, Zap, Eye,
} from 'lucide-react'
import { cn } from '@/lib/utils'
import { UserButton } from '@clerk/nextjs'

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
        background: 'linear-gradient(180deg, rgba(247,243,235,0.94), rgba(222,214,192,0.9))',
        backdropFilter: 'saturate(1.1) blur(6px)',
        WebkitBackdropFilter: 'saturate(1.1) blur(6px)',
        borderRight: '1px solid #B4A788',
        boxShadow: '1px 0 0 rgba(255,255,255,0.4) inset',
      }}
    >
      {/* Logo cartouche */}
      <div
        className="flex h-14 items-center gap-3 px-4"
        style={{ borderBottom: '1px solid #CBBFA4' }}
      >
        <div
          className="flex h-8 w-8 items-center justify-center rounded-lg"
          style={{
            background: '#B0472C',
            boxShadow: '0 1px 2px rgba(140,54,32,0.35), 0 0 0 1px rgba(140,54,32,0.15) inset',
          }}
        >
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path
              d="M12 2L4 6v6c0 5.25 3.5 10.15 8 11.35C16.5 22.15 20 17.25 20 12V6L12 2z"
              fill="#F7F3EB"
              fillOpacity=".95"
            />
            <path
              d="M9 12l2 2 4-4"
              stroke="#B0472C"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </svg>
        </div>
        <div>
          <span
            className="text-sm font-bold tracking-widest"
            style={{
              color: '#20261E',
              letterSpacing: '0.14em',
              fontFamily: 'var(--display)',
            }}
          >
            BULWARK
          </span>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto py-3 px-2">
        {NAV.map((item, i) => {
          if ('divider' in item) {
            return (
              <div
                key={i}
                className="my-2"
                style={{ height: '1px', background: '#CBBFA4' }}
              />
            )
          }
          const Icon = item.icon
          const active =
            pathname === item.href ||
            (item.href !== '/dashboard' && pathname.startsWith(item.href))

          return (
            <Link
              key={item.href}
              href={item.href}
              className={cn(
                'flex items-center gap-2.5 rounded-md px-3 py-2 text-sm transition-colors',
              )}
              style={{
                background: active ? '#B0472C20' : 'transparent',
                color: active ? '#3E6B72' : '#79806F',
                fontWeight: active ? 500 : 400,
              }}
              onMouseEnter={e => {
                if (!active) (e.currentTarget as HTMLElement).style.color = '#464D42'
              }}
              onMouseLeave={e => {
                if (!active) (e.currentTarget as HTMLElement).style.color = '#79806F'
              }}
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
      <div
        className="px-4 pb-2 pt-1"
        style={{ borderTop: '1px solid #F7F3EB' }}
      >
        <p
          className="text-center text-[10px] tracking-widest uppercase"
          style={{ color: '#B4A788' }}
        >
          Fortify · Detect · Defend
        </p>
      </div>

      {/* User */}
      <div className="p-3" style={{ borderTop: '1px solid #CBBFA4' }}>
        <div className="flex items-center gap-2.5 rounded-md px-2 py-1.5">
          <UserButton afterSignOutUrl="/sign-in" />
          <span className="text-xs" style={{ color: '#79806F' }}>Account</span>
        </div>
      </div>
    </aside>
  )
}
