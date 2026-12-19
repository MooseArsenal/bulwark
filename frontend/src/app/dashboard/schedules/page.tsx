'use client'
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { toast } from 'sonner'
import { Clock, Plus, ToggleLeft, ToggleRight, Trash2 } from 'lucide-react'

export default function SchedulesPage() {
  const qc = useQueryClient()
  const [show, setShow] = useState(false)
  const [form, setForm] = useState({ asset_id: '', scan_type: 'full', cron_expression: '0 2 * * 1' })
  const { data: schedules } = useQuery({ queryKey: ['schedules'], queryFn: () => api.get('/api/schedules').then(r => r.data) })
  const { data: assets } = useQuery({ queryKey: ['assets'], queryFn: () => api.get('/api/assets').then(r => r.data) })
  const create = useMutation({ mutationFn: () => api.post('/api/schedules', form), onSuccess: () => { toast.success('Schedule created'); qc.invalidateQueries({ queryKey: ['schedules'] }); setShow(false) }, onError: (e: any) => toast.error(e?.response?.data?.detail ?? 'Failed') })
  const toggle = useMutation({ mutationFn: (id: string) => api.patch(`/api/schedules/${id}/toggle`), onSuccess: () => qc.invalidateQueries({ queryKey: ['schedules'] }) })
  const del = useMutation({ mutationFn: (id: string) => api.delete(`/api/schedules/${id}`), onSuccess: () => { toast.success('Deleted'); qc.invalidateQueries({ queryKey: ['schedules'] }) } })
  return (
    <div className="space-y-5 animate-fade-in max-w-2xl">
      <div className="flex items-center justify-between">
        <h1 className="text-lg font-semibold flex items-center gap-2" style={{ color: '#20261E' }}><Clock className="h-5 w-5" style={{ color: '#B08814' }} /> Schedules</h1>
        <button onClick={() => setShow(v => !v)} className="flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium" style={{ background: '#B0472C', color: '#F7F3EB' }}><Plus className="h-4 w-4" /> New</button>
      </div>
      {show && (
        <div className="rounded-lg p-4 space-y-3" style={{ background: '#F7F3EB', border: '0.5px solid #CBBFA4' }}>
          <select value={form.asset_id} onChange={e => setForm(f => ({ ...f, asset_id: e.target.value }))} className="w-full rounded-lg px-3 py-2 text-sm outline-none" style={{ background: '#DED6C0', border: '0.5px solid #CBBFA4', color: '#20261E' }}>
            <option value="">Select asset</option>
            {(assets ?? []).map((a: any) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
          <div className="flex gap-2">
            {[{ l: 'Daily', c: '0 2 * * *' }, { l: 'Weekly', c: '0 2 * * 1' }, { l: 'Monthly', c: '0 2 1 * *' }].map(p => (
              <button key={p.c} onClick={() => setForm(f => ({ ...f, cron_expression: p.c }))} className="text-xs rounded-md px-2.5 py-1" style={{ background: form.cron_expression === p.c ? '#B0472C20' : '#DED6C0', color: form.cron_expression === p.c ? '#3E6B72' : '#79806F', border: `0.5px solid ${form.cron_expression === p.c ? '#B0472C55' : '#CBBFA4'}` }}>{p.l}</button>
            ))}
          </div>
          <div className="flex gap-2">
            <button onClick={() => create.mutate()} disabled={!form.asset_id || create.isPending} className="rounded-lg px-4 py-2 text-sm font-medium disabled:opacity-40" style={{ background: '#B0472C', color: '#F7F3EB' }}>Create</button>
            <button onClick={() => setShow(false)} className="rounded-lg px-4 py-2 text-sm" style={{ color: '#79806F' }}>Cancel</button>
          </div>
        </div>
      )}
      <div className="space-y-2">
        {(schedules ?? []).length === 0 && <div className="flex h-32 items-center justify-center rounded-lg" style={{ background: '#F7F3EB', border: '0.5px solid #CBBFA4' }}><p className="text-sm" style={{ color: '#79806F' }}>No schedules yet</p></div>}
        {(schedules ?? []).map((s: any) => (
          <div key={s.id} className="flex items-center gap-3 rounded-lg px-4 py-3" style={{ background: '#F7F3EB', border: '0.5px solid #CBBFA4' }}>
            <div className="flex-1"><p className="text-sm" style={{ color: '#20261E' }}>{(assets ?? []).find((a: any) => a.id === s.asset_id)?.name ?? 'Asset'}</p><p className="text-xs" style={{ color: '#79806F' }}>{s.scan_type?.toUpperCase()} · {s.cron_expression}</p></div>
            <button onClick={() => toggle.mutate(s.id)}>{s.is_active ? <ToggleRight className="h-5 w-5" style={{ color: '#3E7A5A' }} /> : <ToggleLeft className="h-5 w-5" style={{ color: '#B4A788' }} />}</button>
            <button onClick={() => del.mutate(s.id)}><Trash2 className="h-4 w-4" style={{ color: '#B4A788' }} /></button>
          </div>
        ))}
      </div>
    </div>
  )
}
