import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common'
import { timingSafeEqual } from 'crypto'
import { AuthService } from './auth.service.js'
import { authConfig, parseCookies, sessionCookieName } from './auth.config.js'

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS'])

/**
 * Global CSRF defence for cookie-authenticated, state-changing requests:
 *  1. Origin must be present and on the allow-list (Sec-Fetch-Site: cross-site is refused outright);
 *  2. the per-session synchronizer token (X-CSRF-Token, delivered only in JSON responses, kept in JS memory, never a cookie)
 *     must match the session's token (constant-time compare).
 * Requests with no session cookie carry no ambient credentials and cannot be forged (login/register are still Origin-checked
 * when an Origin header is sent). SameSite=Strict on the cookie is an additional layer, not the only one.
 */
@Injectable()
export class CsrfGuard implements CanActivate {
  constructor(private auth: AuthService) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    if (ctx.getType() !== 'http') return true
    const req = ctx.switchToHttp().getRequest()
    if (SAFE.has(String(req.method).toUpperCase())) return true

    const cfg = authConfig()
    const origin = req.headers.origin as string | undefined
    const fetchSite = req.headers['sec-fetch-site'] as string | undefined
    const cookieToken = parseCookies(req.headers.cookie)[sessionCookieName()]

    if (origin && !cfg.origins.includes(origin)) throw new ForbiddenException('Origin not allowed')
    if (fetchSite === 'cross-site' && !(origin && cfg.origins.includes(origin))) throw new ForbiddenException('Cross-site request refused')
    if (!cookieToken) return true // no ambient credential => nothing to forge

    if (!origin) throw new ForbiddenException('Origin header required')
    const session = await this.auth.sessionFromToken(cookieToken)
    if (!session) return true // invalid/expired cookie: the auth guard answers 401; nothing is authorised here

    const sent = String(req.headers['x-csrf-token'] || '')
    const a = Buffer.from(sent), b = Buffer.from(session.csrfToken)
    if (a.length !== b.length || !timingSafeEqual(a, b)) throw new ForbiddenException('CSRF token missing or invalid')
    return true
  }
}
