// Which authentication mode the platform runs in. Set at build time via
// NEXT_PUBLIC_AUTH_MODE so the UI renders the right sign-in flow and never
// initialises Clerk when Clerk isn't the active provider.
//
//   local — built-in email/password (default for self-hosting)
//   oidc  — external OIDC provider (login handled outside the SPA)
//   clerk — Clerk-hosted auth
export type AuthMode = 'local' | 'oidc' | 'clerk'

// With the variable unset, infer the mode the way the API's "auto" does: a
// deployment that already has a Clerk publishable key stays on Clerk, so
// upgrading does not swap its sign-in page; anything else is local.
const explicit = (process.env.NEXT_PUBLIC_AUTH_MODE || '').toLowerCase()
const clerkKey = process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY || ''
const clerkConfigured = /^pk_(test|live)_/.test(clerkKey) && !/your_|changeme|here$/i.test(clerkKey)

export const AUTH_MODE: AuthMode =
  explicit === 'local' || explicit === 'oidc' || explicit === 'clerk'
    ? (explicit as AuthMode)
    : clerkConfigured ? 'clerk' : 'local'

export const isClerk = AUTH_MODE === 'clerk'
export const isLocal = AUTH_MODE === 'local'
