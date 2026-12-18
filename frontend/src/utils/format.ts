/** Format a number as USD. Returns '—' for null/undefined. */
export function usd(val: number | null | undefined): string {
  if (val == null) return '—'
  return `$${val.toLocaleString('en-US', { maximumFractionDigits: 0 })}`
}

/** Safely escape text for rendering (prevents XSS when set via innerHTML). */
export function esc(text: string | number | undefined | null): string {
  const d = document.createElement('div')
  d.textContent = String(text ?? '')
  return d.innerHTML
}

/** Format seconds as HH:MM:SS. */
export function nowTime(): string {
  return new Date().toLocaleTimeString('en-US', { hour12: false })
}

/** Capitalise first letter. */
export function cap(s: string): string {
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : ''
}
