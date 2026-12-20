// Local (email/password) auth client. Talks to the backend's /api/auth
// endpoints. Only used when AUTH_MODE is 'local'; Clerk mode uses Clerk's SDK.
//
// The session is an HttpOnly cookie set by the API. Nothing here stores or
// reads the token: script running in the page, including script injected by
// an attacker, has no way to copy it.
import api from './api'

export interface LocalUser {
  id: string
  email: string
  name: string | null
  role: string
}

export interface LoginResult {
  must_change_password: boolean
  user: LocalUser
}

export type SessionState = 'ok' | 'must-change-password' | 'signed-out'

export async function localLogin(email: string, password: string): Promise<LoginResult> {
  const { data } = await api.post('/api/auth/login', { email, password })
  return { must_change_password: !!data.must_change_password, user: data.user }
}

export async function localChangePassword(
  currentPassword: string,
  newPassword: string,
): Promise<void> {
  await api.post('/api/auth/change-password', {
    current_password: currentPassword,
    new_password: newPassword,
  })
}

export async function localLogout(): Promise<void> {
  try {
    await api.post('/api/auth/logout')
  } catch {
    /* the cookie expires on its own; still leave the dashboard */
  }
  if (typeof window !== 'undefined') window.location.href = '/sign-in'
}

// Ask the API who we are. The API is the only authority on the session.
export async function sessionState(): Promise<SessionState> {
  try {
    const { data } = await api.get('/api/auth/me')
    return data?.user?.must_change_password ? 'must-change-password' : 'ok'
  } catch {
    return 'signed-out'
  }
}
