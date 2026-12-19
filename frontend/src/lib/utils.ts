import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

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

export function severityColor(severity: string): string {
  return { CRITICAL:'#9C2B1B', HIGH:'#B08814', MEDIUM:'#B08814', LOW:'#3E7A5A', INFO:'#3E6B72', PASS:'#79806F' }[severity.toUpperCase()] ?? '#79806F'
}

export function riskColor(score: number): string {
  if (score >= 75) return '#9C2B1B'
  if (score >= 50) return '#B08814'
  if (score >= 25) return '#B08814'
  return '#3E7A5A'
}
