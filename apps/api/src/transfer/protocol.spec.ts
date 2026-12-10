import { describe, it, expect } from 'vitest'
import * as api from './protocol'
import * as pkg from '../../../../packages/transfer/src/protocol'
import { canonicalManifest as apiCanon } from '../common/signature'
import { canonicalManifest as pkgCanon, MANIFEST_VERSION } from '@encryptus/crypto'
import { createHash } from 'crypto'

describe('API transfer protocol == packages/transfer protocol (the API re-declares the math to avoid a runtime dependency)', () => {
  const sizes = [1, 15, 1048575, 1048576, 1048577, 2097152, 3 * 1048576 + 99, 10 * 1048576]
  it('part geometry matches for every boundary size', () => {
    for (const n of sizes) {
      expect(api.partCount(n)).toBe(pkg.partCount(n)); expect(api.totalCiphertextSize(n)).toBe(pkg.totalCiphertextSize(n))
      for (let k = 0; k < api.partCount(n); k++) { expect([api.partStart(k), api.partLength(k, n)]).toEqual([pkg.partStart(k), pkg.partLength(k, n)]) }
    }
  })
  it('digest root matches', async () => {
    const hs = Array.from({ length: 5 }, (_, i) => createHash('sha256').update(String(i)).digest('hex'))
    expect(api.partsDigestRoot(hs)).toBe(await pkg.partsDigestRoot(hs))
    expect(() => api.partsDigestRoot([])).toThrow(); expect(() => api.partsDigestRoot(['xx'])).toThrow()
  })
})

describe('media manifest: crypto package and API canonical forms are identical (v2 partsRoot, v1 legacy)', () => {
  const base = { mediaId: 'm', conversationId: 'c', senderId: 's', senderKeyId: 'k', plaintextSize: 5, filename: 'a.txt', mimeType: 'text/plain', signedAt: '2026-01-01T00:00:00.000Z', recipients: [{ userId: 'b', keyId: 'y' }, { userId: 'a', keyId: 'x' }] }
  it('v2', () => {
    const m = { ...base, partsRoot: 'a'.repeat(64) }
    expect(Buffer.from(pkgCanon(m)).equals(apiCanon(m))).toBe(true)
    expect(Buffer.from(pkgCanon(m)).toString()).toContain('encryptus-media-manifest-v2\n')
    expect(MANIFEST_VERSION).toBe(2)
  })
  it('v1 (legacy rows) still verifies with the same canonical bytes', () => {
    const m = { ...base, ciphertextSha256: 'b'.repeat(64) }
    expect(Buffer.from(pkgCanon(m)).equals(apiCanon(m))).toBe(true)
    expect(Buffer.from(pkgCanon(m)).toString()).toContain('encryptus-media-manifest-v1\n')
  })
  it('exactly one digest field is required, and v2 binds a different value than v1 would', () => {
    expect(() => pkgCanon({ ...base } as any)).toThrow(); expect(() => pkgCanon({ ...base, partsRoot: 'a', ciphertextSha256: 'b' } as any)).toThrow()
    expect(() => apiCanon({ ...base } as any)).toThrow()
    expect(Buffer.from(pkgCanon({ ...base, partsRoot: 'c'.repeat(64) })).equals(Buffer.from(pkgCanon({ ...base, ciphertextSha256: 'c'.repeat(64) })))).toBe(false)
  })
})
