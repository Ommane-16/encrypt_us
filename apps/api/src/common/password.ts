import * as bcrypt from 'bcrypt'
import { randomBytes } from 'crypto'
import { hashSecret, verifySecret } from './passphrase.js'

/** New passwords: Argon2id. Existing bcrypt hashes still verify and are upgraded to Argon2id on the next successful login. */
export const hashPassword = hashSecret

export async function verifyPassword(stored: string | null | undefined, password: string): Promise<{ ok: boolean; needsRehash: boolean }> {
  if (!stored) return { ok: false, needsRehash: false }
  if (stored.startsWith('$argon2id$')) return { ok: await verifySecret(stored, password), needsRehash: false }
  if (/^\$2[aby]\$/.test(stored)) {
    const ok = await bcrypt.compare(password, stored).catch(() => false)
    return { ok, needsRehash: ok }
  }
  return { ok: false, needsRehash: false }
}

let dummy: Promise<string> | undefined
/** Verifies against a throw-away hash so unknown/locked accounts cost the same as real ones (timing-oracle mitigation). */
export async function burnPasswordCheck(password: string) {
  dummy ||= hashSecret(randomBytes(16).toString('hex'))
  await verifySecret(await dummy, password)
}

export function assertAcceptablePassword(pw: unknown, ctx: { email?: string; username?: string } = {}): string {
  if (typeof pw !== 'string' || pw.length < 10) throw new Error('Password must be at least 10 characters long')
  if (pw.length > 128) throw new Error('Password exceeds maximum allowed length (128 characters)')
  const low = pw.toLowerCase()
  if ((ctx.email && low.includes(ctx.email.split('@')[0].toLowerCase())) || (ctx.username && low.includes(ctx.username.toLowerCase()))) {
    throw new Error('Password must not contain your username or email name')
  }
  if (/^(.)\1+$/.test(pw) || ['password123', 'passwordpassword', '1234567890', 'qwertyuiop'].includes(low)) throw new Error('Password is too common')
  return pw
}
