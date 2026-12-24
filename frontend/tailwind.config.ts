import type { Config } from 'tailwindcss'

const config: Config = {
  // Dark is opt-in via <html data-theme="dark"> (see public/theme.js).
  darkMode: ['selector', '[data-theme="dark"]'],
  content: ['./src/**/*.{ts,tsx,mdx}'],
  theme: {
    extend: {
      colors: {
        /* ── MooseArsenal suite palette ──────────────────────
           All values reference CSS variables set in src/styles/theme.css,
           so every utility follows light and dark. */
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
        'accent-weak':   'var(--accent-weak)',
        'accent-weak-2': 'var(--accent-weak-2)',
        'accent-text':   'var(--accent-text)',
        'on-accent':     'var(--on-accent)',
        azure:        'var(--azure)',
        brass:        'var(--brass)',
        'brass-weak': 'var(--brass-weak)',
        good:         'var(--good)',
        warn:         'var(--warn)',
        crit:         'var(--crit)',

        /* Severity scale: solid chip + white text, same in light and dark */
        sev: {
          critical: 'var(--sev-critical)',
          high:     'var(--sev-high)',
          medium:   'var(--sev-medium)',
          low:      'var(--sev-low)',
          info:     'var(--sev-info)',
          pass:     'var(--sev-pass)',
        },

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
          DEFAULT:    'hsl(var(--ui-accent))',
          foreground: 'hsl(var(--accent-foreground))',
        },
        destructive: {
          DEFAULT:    'hsl(var(--destructive))',
          foreground: 'hsl(var(--destructive-foreground))',
        },
      },
      borderRadius: {
        xl: 'var(--radius)',        /* nothing rounder than a card */
        lg: 'var(--radius)',        /* 10px: cards, panels */
        md: 'var(--radius-sm)',     /* 7px: chips, inputs */
        sm: '5px',
        btn: 'var(--radius-btn)',   /* 9px: buttons */
      },
      fontFamily: {
        sans:    ['var(--sans)'],
        display: ['var(--display)'],
        mono:    ['var(--mono)'],
      },
      boxShadow: {
        'siege':      'var(--shadow)',
        'siege-lift': 'var(--shadow-lift)',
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
