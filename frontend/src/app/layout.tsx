import type { Metadata } from 'next'
import localFont from 'next/font/local'
import { ClerkProvider } from '@clerk/nextjs'
import { Providers } from '@/components/providers'
import { Toaster } from 'sonner'
import { isClerk } from '@/lib/authMode'
import './globals.css'

/* Fonts are bundled with the app (src/fonts, SIL OFL): no request to Google
   Fonts or any CDN. The UI also asks for Plex Sans 500/700 and Plex Mono
   600; the weight ranges below map those to the nearest bundled file
   instead of letting the browser synthesise a bold. */
const plexSans = localFont({
  src: [
    { path: '../fonts/ibm-plex-sans-latin-400-normal.woff2', weight: '400 500', style: 'normal' },
    { path: '../fonts/ibm-plex-sans-latin-600-normal.woff2', weight: '600 700', style: 'normal' },
  ],
  variable: '--font-plex-sans',
  display: 'swap',
  fallback: ['system-ui', 'sans-serif'],
})
const fraunces = localFont({
  src: [{ path: '../fonts/fraunces-latin-opsz-normal.woff2', weight: '100 900', style: 'normal' }],
  variable: '--font-fraunces',
  display: 'swap',
  fallback: ['Georgia', 'serif'],
})
const plexMono = localFont({
  src: [
    { path: '../fonts/ibm-plex-mono-latin-400-normal.woff2', weight: '400', style: 'normal' },
    { path: '../fonts/ibm-plex-mono-latin-500-normal.woff2', weight: '500 700', style: 'normal' },
  ],
  variable: '--font-plex-mono',
  display: 'swap',
  fallback: ['ui-monospace', 'monospace'],
})

export const metadata: Metadata = {
  title: { default: 'Bulwark', template: '%s — Bulwark' },
  description: 'Fortify · Detect · Defend',
}

/* Clerk's own components (sign-in, sign-up, user menu) take the suite
   accent, radius and typeface. Clerk derives shades from these values in
   JavaScript, so they are literal brand colours rather than CSS variables;
   see the sign-in page for how its card sits in dark mode. */
const clerkAppearance = {
  variables: {
    colorPrimary: '#B0472C',
    colorDanger: '#9C2B1B',
    colorSuccess: '#3E7A5A',
    colorWarning: '#B08814',
    colorText: '#20261E',
    colorTextSecondary: '#464D42',
    colorBackground: '#F7F3EB',
    colorInputBackground: '#FBF7EF',
    colorInputText: '#20261E',
    borderRadius: '9px',
    fontFamily: 'var(--sans)',
  },
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  // data-theme is set on <html> by /theme.js before React hydrates, hence
  // suppressHydrationWarning.
  const tree = (
    <html
      lang="en"
      className={`${plexSans.variable} ${fraunces.variable} ${plexMono.variable}`}
      suppressHydrationWarning
    >
      <head>
        {/* Blocking on purpose: applies the stored light/dark choice before
            first paint. A static same-origin file, not an inline script, so
            a strict Content-Security-Policy stays possible. */}
        {/* eslint-disable-next-line @next/next/no-sync-scripts */}
        <script src="/theme.js" />
      </head>
      <body className="min-h-screen antialiased" suppressHydrationWarning>
        {/* Coordinate-grid backdrop */}
        <div className="map-bg" aria-hidden="true" />
        <Providers>
          {children}
          <Toaster position="bottom-right" richColors />
        </Providers>
      </body>
    </html>
  )

  // Only mount ClerkProvider when Clerk is the active mode — it requires a
  // publishable key and would throw otherwise.
  return isClerk ? <ClerkProvider appearance={clerkAppearance}>{tree}</ClerkProvider> : tree
}
