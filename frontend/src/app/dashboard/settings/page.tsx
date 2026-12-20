'use client'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { Settings, CreditCard, ExternalLink } from 'lucide-react'
import { tint } from '@/lib/utils'

const PC: Record<string, string> = { starter: 'var(--azure)', pro: 'var(--accent)', enterprise: 'var(--brass)' }

export default function SettingsPage() {
  const { data: me } = useQuery({ queryKey: ['me'], queryFn: () => api.get('/api/auth/me').then(r => r.data) })
  const { data: plans } = useQuery({ queryKey: ['plans'], queryFn: () => api.get('/api/billing/plans').then(r => r.data) })
  const openPortal = async () => { const r = await api.post('/api/billing/portal'); window.open(r.data.url, '_blank') }
  const openCheckout = async (pid: string) => { const r = await api.post('/api/billing/checkout', { price_id: pid, success_url: window.location.origin + '/dashboard/settings', cancel_url: window.location.origin + '/dashboard/settings' }); window.open(r.data.url, '_blank') }
  return (
    <div className="space-y-6 animate-fade-in max-w-2xl">
      <h1 className="text-lg font-semibold flex items-center gap-2" style={{ color: 'var(--ink)' }}><Settings className="h-5 w-5" style={{ color: 'var(--ink-faint)' }} /> Settings</h1>
      <div className="rounded-lg p-5 space-y-3" style={{ background: 'var(--surface)', border: '0.5px solid var(--line)' }}>
        <p className="text-sm font-medium" style={{ color: 'var(--ink)' }}>Account</p>
        <div className="flex items-center gap-3">
          <div className="h-10 w-10 rounded-full flex items-center justify-center text-sm font-bold" style={{ background: 'var(--accent-weak)', color: 'var(--accent-text)' }}>{me?.name?.[0] ?? '?'}</div>
          <div><p className="text-sm font-medium" style={{ color: 'var(--ink)' }}>{me?.name ?? '—'}</p><p className="text-xs" style={{ color: 'var(--ink-faint)' }}>{me?.email} · {me?.role}</p></div>
        </div>
      </div>
      {me?.org && (
        <div className="rounded-lg p-5 space-y-4" style={{ background: 'var(--surface)', border: '0.5px solid var(--line)' }}>
          <div className="flex items-center justify-between">
            <p className="text-sm font-medium" style={{ color: 'var(--ink)' }}>Plan</p>
            <span className="text-xs rounded-full px-2 py-0.5 capitalize font-medium" style={{ background: tint(PC[me.org.plan] ?? 'var(--azure)', 13), color: PC[me.org.plan] ?? 'var(--azure)' }}>{me.org.plan}</span>
          </div>
          <div className="flex items-center gap-4">
            <div><p className="text-2xl font-bold" style={{ color: 'var(--ink)' }}>{me.org.scan_count_month}</p><p className="text-xs" style={{ color: 'var(--ink-faint)' }}>scans this month</p></div>
            <span style={{ color: 'var(--line-strong)' }}>/</span>
            <div><p className="text-2xl font-bold" style={{ color: 'var(--ink-faint)' }}>{me.org.scan_limit >= 99999 ? '∞' : me.org.scan_limit}</p><p className="text-xs" style={{ color: 'var(--ink-faint)' }}>limit</p></div>
          </div>
          <div className="h-1.5 rounded-full overflow-hidden" style={{ background: 'var(--ground)' }}><div className="h-1.5 rounded-full" style={{ width: `${Math.min(me.org.scan_count_month / me.org.scan_limit * 100, 100)}%`, background: PC[me.org.plan] ?? 'var(--azure)' }} /></div>
          <button onClick={openPortal} className="flex items-center gap-2 text-sm hover:underline" style={{ color: 'var(--accent-text)' }}><CreditCard className="h-4 w-4" /> Manage billing <ExternalLink className="h-3.5 w-3.5" /></button>
        </div>
      )}
      {plans && me?.org && (
        <div className="rounded-lg p-5 space-y-4" style={{ background: 'var(--surface)', border: '0.5px solid var(--line)' }}>
          <p className="text-sm font-medium" style={{ color: 'var(--ink)' }}>Upgrade</p>
          <div className="grid grid-cols-3 gap-3">
            {(plans ?? []).filter((p: any) => p.id !== me.org.plan).map((plan: any) => (
              <button key={plan.id} onClick={() => plan.price_id && openCheckout(plan.price_id)} className="rounded-lg p-3 text-left hover-wash" style={{ background: 'var(--ground)', border: `0.5px solid ${tint(PC[plan.id] ?? 'var(--line)', 27)}` }}>
                <p className="text-sm font-semibold" style={{ color: PC[plan.id] ?? 'var(--ink)' }}>{plan.name}</p>
                <p className="text-base font-bold mt-1" style={{ color: 'var(--ink)' }}>{plan.price_monthly ? `$${plan.price_monthly}/mo` : 'Custom'}</p>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
