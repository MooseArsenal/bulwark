import type { Metadata } from 'next'
import { Fraunces, IBM_Plex_Sans, IBM_Plex_Mono } from 'next/font/google'
import { ClerkProvider } from '@clerk/nextjs'
import { Providers } from '@/components/providers'
import { Toaster } from 'sonner'
import './globals.css'

const plexSans = IBM_Plex_Sans({
  subsets: ['latin'],
  weight: ['400', '500', '600', '700'],
  variable: '--font-plex-sans',
  display: 'swap',
})
const fraunces = Fraunces({
  subsets: ['latin'],
  weight: ['500', '600', '700'],
  variable: '--font-fraunces',
  display: 'swap',
})
const plexMono = IBM_Plex_Mono({
  subsets: ['latin'],
  weight: ['400', '500', '600'],
  variable: '--font-plex-mono',
  display: 'swap',
})

export const metadata: Metadata = {
  title: { default: 'Bulwark', template: '%s — Bulwark' },
  description: 'Fortify · Detect · Defend',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <ClerkProvider>
      <html
        lang="en"
        className={`${plexSans.variable} ${fraunces.variable} ${plexMono.variable}`}
        suppressHydrationWarning
      >
        <body className="min-h-screen antialiased" suppressHydrationWarning>
          {/* Coordinate-grid backdrop — anchors the cartographic feel */}
          <div className="map-bg" aria-hidden="true" />
          <Providers>
            {children}
            <Toaster position="bottom-right" richColors />
          </Providers>
        </body>
      </html>
    </ClerkProvider>
  )
}
