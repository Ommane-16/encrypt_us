import { describe, it, expect } from 'vitest'
import { createHash } from 'crypto'
import { hashSecret, verifySecret } from './passphrase'

describe('passphrase hashing (Argon2id)', () => {
  it('produces salted Argon2id PHC strings and verifies correctly', async () => {
    const a = await hashSecret('correct horse'), b = await hashSecret('correct horse')
    expect(a).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/)
    expect(a).not.toBe(b) // unique salt per hash
    expect(await verifySecret(a, 'correct horse')).toBe(true)
    expect(await verifySecret(a, 'wrong')).toBe(false)
  })
  it('never accepts legacy SHA-256 digests or malformed hashes', async () => {
    const sha = createHash('sha256').update('secret123').digest('hex')
    expect(await verifySecret(sha, 'secret123')).toBe(false)
    expect(await verifySecret('$argon2id$garbage', 'x')).toBe(false)
    expect(await verifySecret(null, 'x')).toBe(false)
  })
  it('hash latency is bounded (calibration sanity)', async () => {
    const t = Date.now(); await hashSecret('x'.repeat(16)); expect(Date.now() - t).toBeLessThan(2000)
  })
})
