'use client'
import { useEffect, useState } from 'react'
import { useRouter } from 'next/navigation'
import { sessionState } from '@/lib/authClient'

// Client-side route guard for local/OIDC mode. The session cookie is HttpOnly,
// so the page cannot see it; it asks the API instead. The API is always the
// real authority (it rejects any request without a valid session), so this
// only decides whether to render the dashboard shell or go to sign-in. An
// account that still has to replace its password is sent there too.
export function AuthGuard({ children }: { children: React.ReactNode }) {
  const router = useRouter()
  const [ok, setOk] = useState(false)

  useEffect(() => {
    let cancelled = false
    sessionState().then((state) => {
      if (cancelled) return
      if (state === 'ok') setOk(true)
      else router.replace('/sign-in')
    })
    return () => { cancelled = true }
  }, [router])

  if (!ok) return null
  return <>{children}</>
}
