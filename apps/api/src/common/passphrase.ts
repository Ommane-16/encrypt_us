import { hash, verify } from '@node-rs/argon2'

/**
 * Argon2id, OWASP-minimum profile (m = 19 MiB, t = 2, p = 1) with a unique random salt per hash (embedded in the PHC
 * string). Calibration on the CI/deploy host is documented in docs/KEY_MANAGEMENT.md; raise memoryCost if latency allows.
 */
export const ARGON2_OPTIONS = { algorithm: 2 /* Argon2id */, memoryCost: 19456, timeCost: 2, parallelism: 1 } as const

export const hashSecret = (secret: string): Promise<string> => hash(secret, ARGON2_OPTIONS)

export async function verifySecret(encoded: string | null | undefined, secret: string): Promise<boolean> {
  if (!encoded || !encoded.startsWith('$argon2id$')) return false // legacy/unknown formats are never accepted
  try { return await verify(encoded, secret) } catch { return false }
}
