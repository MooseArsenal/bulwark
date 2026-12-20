import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'
import type { CSSProperties } from 'react'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function formatDate(date: string | Date) {
  return new Date(date).toLocaleDateString('en-GB', {
    day: 'numeric', month: 'short', year: 'numeric',
  })
}

export function formatRelative(date: string | Date) {
  const diff = Date.now() - new Date(date).getTime()
  const mins = Math.floor(diff / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins}m ago`
  const hrs = Math.floor(mins / 60)
  if (hrs < 24) return `${hrs}h ago`
  const days = Math.floor(hrs / 24)
  return `${days}d ago`
}

/* ── Severity ──────────────────────────────────────────────────────────
   The MooseArsenal suite scale: five distinct levels plus pass/none, shown
   as a solid chip with white text, identical in light and dark. This is
   the one place the dashboard defines them; the CSS mirror is the
   --sev-* tokens in src/styles/theme.css and the PDF report's copy is in
   backend/app/services/report_generator.py. */
export const SEVERITY = {
  CRITICAL: '#9C1F17',
  HIGH:     '#C0392B',
  MEDIUM:   '#B9770E',
  LOW:      '#1E7A46',
  INFO:     '#3E6B72',
  PASS:     '#7C6A55',
} as const

export type SeverityName = keyof typeof SEVERITY

const SEVERITY_ALIASES: Record<string, SeverityName> = {
  INFORMATIONAL: 'INFO',
  NONE: 'PASS',
}

function severityName(severity: string | null | undefined): SeverityName {
  const key = String(severity ?? '').toUpperCase()
  if (key in SEVERITY) return key as SeverityName
  return SEVERITY_ALIASES[key] ?? 'PASS'
}

/** The solid severity colour: chip fills and chart fills. Case-insensitive;
    anything unrecognised gets the pass/none colour. */
export function severityColor(severity: string | null | undefined): string {
  return SEVERITY[severityName(severity)]
}

/** Severity as TEXT (counts, labels) or a tint on a surface. Same hue as the
    chip in light mode, lightened in dark so it stays readable. */
export function severityInk(severity: string | null | undefined): string {
  return `var(--sev-${severityName(severity).toLowerCase()}-ink)`
}

/** Inline style for a severity chip: solid fill, white text. */
export function severityChip(severity: string | null | undefined): CSSProperties {
  return { background: severityColor(severity), color: '#FFFFFF' }
}

/** 0-100 risk score on the severity scale (four bands), for text and
    thin meter fills. */
export function riskColor(score: number): string {
  if (score >= 75) return severityInk('CRITICAL')
  if (score >= 50) return severityInk('HIGH')
  if (score >= 25) return severityInk('MEDIUM')
  return severityInk('LOW')
}

/** A translucent tint of any colour (hex or CSS variable), for washes and
    soft borders. Replaces the old `${hex}22` suffix trick, which cannot
    take a CSS variable. `pct` is the share of the colour, 0-100. */
export function tint(color: string, pct: number): string {
  return `color-mix(in srgb, ${color} ${pct}%, transparent)`
}

/* Workflow state colours (scan status, finding status). These are theme
   tokens, not severities, so they shift between light and dark. */
export const SCAN_STATUS_COLOR: Record<string, string> = {
  completed: 'var(--good)',
  running:   'var(--azure)',
  failed:    'var(--crit)',
  queued:    'var(--warn)',
  cancelled: 'var(--ink-faint)',
}

/** Shared Recharts tooltip styling, on theme tokens. */
export const CHART_TOOLTIP = {
  contentStyle: {
    background: 'var(--surface)',
    border: '1px solid var(--line-strong)',
    borderRadius: 'var(--radius-sm)',
    fontSize: '12px',
    color: 'var(--ink)',
  } as CSSProperties,
  labelStyle: { color: 'var(--ink-faint)' } as CSSProperties,
  itemStyle: { color: 'var(--ink)' } as CSSProperties,
}
