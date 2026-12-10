/** Minimal same-origin client. Session = httpOnly cookie; the CSRF token lives only in this module's memory. */
let csrf: string | null = null
export const setCsrf = (t: string | null) => { csrf = t }
export class ApiError extends Error {
  status: number; body?: any
  constructor(status: number, message: string, body?: any) { super(message); this.status = status; this.body = body }
}

export async function api<T = any>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const method = init.method ?? 'GET'
  const res = await fetch(`/api${path}`, {
    method, credentials: 'include',
    headers: { ...(init.body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(method !== 'GET' && csrf ? { 'X-CSRF-Token': csrf } : {}) },
    body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
  })
  const text = await res.text(); let body: any = text; try { body = JSON.parse(text) } catch { /* not JSON */ }
  if (!res.ok) throw new ApiError(res.status, (typeof body === 'object' && (Array.isArray(body?.message) ? body.message.join(', ') : body?.message)) || res.statusText, body)
  return body as T
}
export const fmtBytes = (n: number) => { const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB']; let i = 0; while (n >= 1024 && i < u.length - 1) { n /= 1024; i++ } return `${n.toFixed(i ? 1 : 0)} ${u[i]}` }
export const fmtDate = (d: string | null | undefined) => (d ? new Date(d).toLocaleString() : '—')
