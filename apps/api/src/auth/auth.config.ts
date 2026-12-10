const int = (v: string | undefined, d: number) => { const n = parseInt(v ?? '', 10); return Number.isFinite(n) && n > 0 ? n : d }
export const authConfig = () => ({
  production: process.env.NODE_ENV === 'production',
  idleMs: int(process.env.SESSION_IDLE_MINUTES, 30) * 60_000,
  absoluteMs: int(process.env.SESSION_ABSOLUTE_HOURS, 12) * 3_600_000,
  maxFailedLogins: int(process.env.LOGIN_MAX_FAILURES, 5),
  allowBearer: process.env.ALLOW_BEARER_AUTH === 'true', // non-browser clients only; OFF by default
  secureCookies: (process.env.COOKIE_SECURE ?? (process.env.NODE_ENV === 'production' ? 'true' : 'false')) === 'true',
  origins: (process.env.CORS_ORIGINS || 'http://localhost:3001').split(',').map((s) => s.trim()).filter(Boolean),
})

/** __Host- prefix (Secure, Path=/, no Domain) when cookies are Secure: blocks subdomain cookie injection/fixation. */
export const sessionCookieName = () => (authConfig().secureCookies ? '__Host-eu_session' : 'eu_session')

export const cookieOptions = (maxAgeMs?: number) => ({
  httpOnly: true,
  secure: authConfig().secureCookies,
  sameSite: 'strict' as const,
  path: '/',
  ...(maxAgeMs ? { maxAge: maxAgeMs } : {}),
})

export function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  for (const part of (header || '').split(';')) {
    const i = part.indexOf('=')
    if (i < 1) continue
    const k = part.slice(0, i).trim(); let v = part.slice(i + 1).trim()
    if (v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1)
    try { out[k] = decodeURIComponent(v) } catch { out[k] = v }
  }
  return out
}
