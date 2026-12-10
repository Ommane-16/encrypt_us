import type { INestApplication } from '@nestjs/common'
import helmet from 'helmet'
import { authConfig } from './auth/auth.config.js'

/** Shared by main.ts and the HTTP tests so tests exercise the REAL security configuration. */
// Prisma returns BigInt for file sizes; JSON.stringify cannot serialise BigInt natively. Max file size is 100 MB, so Number is exact.
;(BigInt.prototype as any).toJSON = function () { return Number(this) }

/** Refuses to start in production with weak or placeholder configuration. Returns the list of problems (empty = fine). */
export function productionConfigProblems(env: NodeJS.ProcessEnv = process.env): string[] {
  const problems: string[] = []
  const secret = env.JWT_SECRET || ''
  if (secret.length < 32) problems.push('JWT_SECRET must be at least 32 characters')
  if (/change|dev|example|secret-key|placeholder|password|default|test/i.test(secret)) problems.push('JWT_SECRET looks like a placeholder')
  if (new Set(secret).size < 12) problems.push('JWT_SECRET has too little variety (use `openssl rand -base64 48`)')
  if (!env.DATABASE_URL) problems.push('DATABASE_URL is required')
  if (/(^|[:@/])(postgres|encryptus|encryptus_dev|password)(@|:)/i.test((env.DATABASE_URL || '').replace(/^[a-z]+:\/\//, '')) && /:(encryptus_dev|password|postgres)@/i.test(env.DATABASE_URL || '')) problems.push('DATABASE_URL uses a default password')
  if (env.COOKIE_SECURE === 'false') problems.push('COOKIE_SECURE must not be false in production')
  if (env.ALLOW_BEARER_AUTH === 'true') problems.push('ALLOW_BEARER_AUTH must be off for the browser deployment')
  if ((env.MFA_ENCRYPTION_KEY || '').length < 32) problems.push('MFA_ENCRYPTION_KEY (>= 32 chars, distinct from JWT_SECRET) is required to protect TOTP secrets')
  if (env.MFA_ENCRYPTION_KEY && env.MFA_ENCRYPTION_KEY === env.JWT_SECRET) problems.push('MFA_ENCRYPTION_KEY must differ from JWT_SECRET')
  if (!env.SMTP_URL) problems.push('SMTP_URL is required (email verification and password reset need a mail transport)')
  if (!env.APP_BASE_URL || !/^https:\/\//.test(env.APP_BASE_URL)) problems.push('APP_BASE_URL must be the public https:// URL (used in emailed links)')
    if (!env.TRUST_PROXY_HOPS) problems.push('TRUST_PROXY_HOPS must be set explicitly (number of trusted reverse proxies in front of the API)')
  return problems
}

export function configureApp(app: INestApplication) {
  const cfg = authConfig()
  const http = app.getHttpAdapter().getInstance()
  // Behind nginx set TRUST_PROXY_HOPS=1 so req.ip is the real client (never read X-Forwarded-For directly).
  http.set('trust proxy', parseInt(process.env.TRUST_PROXY_HOPS || '0', 10))
  http.disable('x-powered-by')

  if (cfg.production && cfg.origins.some((o) => o === '*' || !/^https:\/\//.test(o))) {
    throw new Error('FATAL: CORS_ORIGINS must be an explicit list of https:// origins in production')
  }

  // The API serves JSON only: lock the CSP down completely (the SPA's CSP is set by nginx).
  app.use(helmet({
    contentSecurityPolicy: { directives: { defaultSrc: ["'none'"], frameAncestors: ["'none'"], baseUri: ["'none'"], formAction: ["'none'"] } },
    crossOriginEmbedderPolicy: false,
    crossOriginResourcePolicy: { policy: 'same-origin' },
    referrerPolicy: { policy: 'no-referrer' },
    hsts: cfg.production ? { maxAge: 31536000, includeSubDomains: true, preload: false } : false,
  }))

  app.enableCors({
    origin: cfg.origins,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'X-CSRF-Token', 'x-passphrase', 'x-part-sha256', 'Range', 'If-Match'],
    exposedHeaders: ['Content-Range', 'Accept-Ranges', 'ETag', 'Content-Length'],
  })
  app.setGlobalPrefix('api')
}
