import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, timingSafeEqual } from 'crypto'

/** RFC 4648 base32 (no padding) and RFC 6238 TOTP (HMAC-SHA1, 30 s, 6 digits): the interoperable authenticator-app profile. */
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
export const base32 = (b: Buffer) => { let bits = 0, v = 0, out = ''; for (const x of b) { v = (v << 8) | x; bits += 8; while (bits >= 5) { out += ALPHABET[(v >>> (bits - 5)) & 31]; bits -= 5 } } if (bits) out += ALPHABET[(v << (5 - bits)) & 31]; return out }
export const unbase32 = (s: string) => { let bits = 0, v = 0; const out: number[] = []; for (const c of s.replace(/=+$/, '').toUpperCase()) { const i = ALPHABET.indexOf(c); if (i < 0) throw new Error('bad base32'); v = (v << 5) | i; bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8 } } return Buffer.from(out) }

export const newSecret = () => randomBytes(20) // 160-bit, as recommended by RFC 4226
export const STEP_SECONDS = 30
export function hotp(secret: Buffer, counter: number | bigint): string {
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(counter))
  const h = createHmac('sha1', secret).update(b).digest(); const o = h[19] & 15
  return String(((h[o] & 0x7f) << 24 | h[o + 1] << 16 | h[o + 2] << 8 | h[o + 3]) % 1_000_000).padStart(6, '0')
}
export const stepAt = (ms = Date.now()) => Math.floor(ms / 1000 / STEP_SECONDS)
/** Returns the matching time step (for replay protection) within ±1 step of `now`, or null. Constant-time per candidate. */
export function verifyTotp(secret: Buffer, code: string, now = Date.now()): number | null {
  if (!/^\d{6}$/.test(code)) return null
  let hit: number | null = null
  for (const d of [-1, 0, 1]) { const st = stepAt(now) + d, a = Buffer.from(hotp(secret, st)), b = Buffer.from(code); if (timingSafeEqual(a, b)) hit = st }
  return hit
}
export const otpauthUri = (secret: Buffer, account: string, issuer = 'EncryptUs') =>
  `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${base32(secret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=${STEP_SECONDS}`

/** The TOTP secret is encrypted at rest (AES-256-GCM). The key comes from MFA_ENCRYPTION_KEY (required in production). */
const key = () => createHash('sha256').update('encryptus-mfa-v1\n' + (process.env.MFA_ENCRYPTION_KEY || process.env.JWT_SECRET || 'development-secret-key-do-not-use-in-production')).digest()
export function sealSecret(secret: Buffer): string {
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key(), iv); const ct = Buffer.concat([c.update(secret), c.final()])
  return ['v1', iv.toString('base64url'), ct.toString('base64url'), c.getAuthTag().toString('base64url')].join('.')
}
export function openSecret(sealed: string): Buffer {
  const [v, iv, ct, tag] = sealed.split('.'); if (v !== 'v1' || !iv || !ct || !tag) throw new Error('bad sealed secret')
  const d = createDecipheriv('aes-256-gcm', key(), Buffer.from(iv, 'base64url')); d.setAuthTag(Buffer.from(tag, 'base64url'))
  return Buffer.concat([d.update(Buffer.from(ct, 'base64url')), d.final()])
}

// ── short-lived MFA challenge token (issued after a correct password, redeemed with a TOTP/recovery code) ──
const macKey = () => createHmac('sha256', process.env.JWT_SECRET || 'development-secret-key-do-not-use-in-production').update('encryptus-mfa-challenge-v1').digest()
export function signChallenge(userId: string, ttlMs = 5 * 60_000) {
  const body = Buffer.from(`${userId}.${Date.now() + ttlMs}`).toString('base64url')
  return `${body}.${createHmac('sha256', macKey()).update(body).digest('base64url')}`
}
export function readChallenge(tok: unknown): string | null {
  if (typeof tok !== 'string' || tok.length > 300) return null
  const [body, sig] = tok.split('.'); if (!body || !sig) return null
  const want = createHmac('sha256', macKey()).update(body).digest(); let got: Buffer; try { got = Buffer.from(sig, 'base64url') } catch { return null }
  if (got.length !== want.length || !timingSafeEqual(got, want)) return null
  const [uid, exp] = Buffer.from(body, 'base64url').toString().split('.')
  return uid && Number(exp) > Date.now() ? uid : null
}

export const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')
export const randomToken = () => randomBytes(32).toString('base64url')
export const newRecoveryCode = () => { const s = base32(randomBytes(7)).slice(0, 10).toLowerCase(); return `${s.slice(0, 5)}-${s.slice(5)}` }
