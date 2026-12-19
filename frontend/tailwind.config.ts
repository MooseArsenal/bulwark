import type { Config } from 'tailwindcss'

const config: Config = {
  darkMode: 'class',
  content: ['./src/**/*.{ts,tsx,mdx}'],
  theme: {
    extend: {
      colors: {
        /* ── MooseArsenal / SiegeTower brand palette ─────────
           All values reference CSS variables set in theme.css. */
        ground:       'var(--ground)',
        'ground-2':   'var(--ground-2)',
        surface:      'var(--surface)',
        'surface-2':  'var(--surface-2)',
        field:        'var(--field)',
        ink:          'var(--ink)',
        'ink-soft':   'var(--ink-soft)',
        'ink-faint':  'var(--ink-faint)',
        line:         'var(--line)',
        'line-strong':'var(--line-strong)',
        terracotta:   'var(--accent)',
        'terracotta-deep': 'var(--accent-deep)',
        azure:        'var(--azure)',
        brass:        'var(--brass)',
        good:         'var(--good)',
        warn:         'var(--warn)',
        crit:         'var(--crit)',

        /* ── shadcn/ui HSL variables (kept for downstream compat) ─ */
        background: 'hsl(var(--background))',
        foreground: 'hsl(var(--foreground))',
        card: {
          DEFAULT:    'hsl(var(--card))',
          foreground: 'hsl(var(--card-foreground))',
        },
        border:  'hsl(var(--border))',
        input:   'hsl(var(--input))',
        ring:    'hsl(var(--ring))',
        primary: {
          DEFAULT:    'hsl(var(--primary))',
          foreground: 'hsl(var(--primary-foreground))',
        },
        secondary: {
          DEFAULT:    'hsl(var(--secondary))',
          foreground: 'hsl(var(--secondary-foreground))',
        },
        muted: {
          DEFAULT:    'hsl(var(--muted))',
          foreground: 'hsl(var(--muted-foreground))',
        },
        accent: {
          DEFAULT:    'hsl(var(--accent))',
          foreground: 'hsl(var(--accent-foreground))',
        },
        destructive: {
          DEFAULT:    'hsl(var(--destructive))',
          foreground: 'hsl(var(--destructive-foreground))',
        },
      },
      borderRadius: {
        lg: 'var(--radius)',
        md: 'calc(var(--radius) - 2px)',
        sm: 'calc(var(--radius) - 4px)',
      },
      fontFamily: {
        sans:    ['var(--font-plex-sans)', 'IBM Plex Sans', 'system-ui', 'sans-serif'],
        display: ['var(--font-fraunces)',  'Fraunces', 'Georgia', 'serif'],
        mono:    ['var(--font-plex-mono)', 'IBM Plex Mono', 'ui-monospace', 'monospace'],
      },
      boxShadow: {
        'siege':      '0 1px 2px rgba(36,42,34,.11), 0 12px 26px -14px rgba(36,42,34,.34)',
        'siege-lift': '0 3px 7px rgba(36,42,34,.14), 0 24px 48px -20px rgba(36,42,34,.40)',
      },
      keyframes: {
        'fade-in': {
          '0%':   { opacity: '0', transform: 'translateY(4px)' },
          '100%': { opacity: '1', transform: 'translateY(0)' },
        },
      },
      animation: {
        'fade-in': 'fade-in 0.2s ease-out',
      },
    },
  },
  plugins: [],
}

export default config
