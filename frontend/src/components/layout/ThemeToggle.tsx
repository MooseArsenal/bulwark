'use client'

import { useEffect, useState } from 'react'
import { Moon, Sun } from 'lucide-react'

type Theme = 'light' | 'dark'

declare global {
  interface Window {
    bulwarkTheme?: {
      current: () => Theme
      set: (t: Theme) => Theme
      toggle: () => Theme
    }
  }
}

/* The stored choice is applied to <html data-theme> by /theme.js before
   first paint; this button only reads that attribute after mount (so the
   server and first client render agree) and flips it. */
export function ThemeToggle() {
  const [theme, setTheme] = useState<Theme | null>(null)

  useEffect(() => {
    const read = (): Theme =>
      document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light'
    setTheme(read())
    const onChange = () => setTheme(read())
    window.addEventListener('bulwark-theme', onChange)
    window.addEventListener('storage', onStorage)
    function onStorage(e: StorageEvent) {
      if (e.key !== 'bulwark-theme') return
      // Another tab changed it: follow without writing back.
      if (e.newValue === 'dark') document.documentElement.setAttribute('data-theme', 'dark')
      else document.documentElement.removeAttribute('data-theme')
      setTheme(read())
    }
    return () => {
      window.removeEventListener('bulwark-theme', onChange)
      window.removeEventListener('storage', onStorage)
    }
  }, [])

  function toggle() {
    if (window.bulwarkTheme) {
      setTheme(window.bulwarkTheme.toggle())
      return
    }
    // /theme.js did not load: still switch, and try to remember it.
    const next: Theme = theme === 'dark' ? 'light' : 'dark'
    if (next === 'dark') document.documentElement.setAttribute('data-theme', 'dark')
    else document.documentElement.removeAttribute('data-theme')
    try { localStorage.setItem('bulwark-theme', next) } catch { /* private mode */ }
    setTheme(next)
  }

  const dark = theme === 'dark'
  const label = dark ? 'Switch to light mode' : 'Switch to dark mode'

  return (
    <button
      type="button"
      onClick={toggle}
      aria-label={label}
      title={label}
      aria-pressed={dark}
      className="flex h-8 w-8 items-center justify-center rounded-md border border-line bg-surface text-ink-soft transition-colors hover:border-line-strong hover:text-ink"
    >
      {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
    </button>
  )
}
