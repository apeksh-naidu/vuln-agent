/**
 * Base URL for API calls.
 * In dev (Vite): set to http://localhost:8000 via .env.development
 * In prod (FastAPI serves the built app): empty string → relative URLs
 */
const API_BASE: string = (import.meta.env.VITE_API_URL as string) ?? ''

/** Build an absolute (dev) or relative (prod) API URL. */
export function apiUrl(path: string): string {
  return `${API_BASE}${path}`
}

/** Cancel the currently-running workflow. */
export async function cancelWorkflow(): Promise<void> {
  try {
    await fetch(apiUrl('/api/cancel'), { method: 'POST' })
  } catch {
    // Best-effort — the SSE stream will reflect the cancelled state
  }
}
