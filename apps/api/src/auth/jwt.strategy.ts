import { Injectable, UnauthorizedException } from '@nestjs/common'
import { PassportStrategy } from '@nestjs/passport'
import { Strategy } from 'passport-jwt'
import { PrismaService } from '../prisma.service.js'
import { AuthService } from './auth.service.js'
import { authConfig, parseCookies, sessionCookieName } from './auth.config.js'

/**
 * Credential = a signed token carrying a SESSION ID, taken from the httpOnly cookie. The signature alone is never enough:
 * every request is checked against the Session table (revocation, idle + absolute expiry) and the account state.
 * Authorization-header Bearer tokens are ignored unless ALLOW_BEARER_AUTH=true (non-browser clients).
 */
const extract = (req: any): string | null => {
  const fromCookie = parseCookies(req?.headers?.cookie)[sessionCookieName()]
  if (fromCookie) return fromCookie
  if (authConfig().allowBearer) {
    const h = req?.headers?.authorization
    if (typeof h === 'string' && h.startsWith('Bearer ')) return h.slice(7)
  }
  return null
}

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy) {
  constructor(private prisma: PrismaService, private auth: AuthService) {
    super({
      jwtFromRequest: extract,
      ignoreExpiration: false,
      secretOrKey: process.env.JWT_SECRET || 'development-secret-key-do-not-use-in-production',
      passReqToCallback: true,
    })
  }

  async validate(_req: any, payload: any) {
    const session = await this.auth.validateSession(payload?.sid, payload?.sub)
    if (!session) throw new UnauthorizedException('Session expired or revoked')
    const user = await this.prisma.user.findUnique({ where: { id: payload.sub } })
    if (!user || !user.isActive) throw new UnauthorizedException('User account is inactive or does not exist')
    // The role is re-read from the database on EVERY request: revoking admin rights takes effect immediately.
    return { userId: user.id, email: user.email, sessionId: session.id, deviceId: payload.deviceId, role: (user as any).role ?? 'USER' }
  }
}
