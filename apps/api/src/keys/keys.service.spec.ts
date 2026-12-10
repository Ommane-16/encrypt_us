import { describe, it, expect, beforeEach } from 'vitest'
import { BadRequestException, ConflictException, NotFoundException, UnauthorizedException, ForbiddenException } from '@nestjs/common'
import * as C from '@encryptus/crypto'
import { makeWorld, PASSWORD } from '../../test/harness'
import { canonicalManifest } from '../common/signature'

const nb = () => C.generateIdentityBundle()
const body = (b: any, extra: object = {}) => ({ publicKey: b.ecdhPublicKey, signingPublicKey: b.signingPublicKey, ...extra })

describe('KeysService (public-key registry)', () => {
  let w: Awaited<ReturnType<typeof makeWorld>>
  beforeEach(async () => { w = await makeWorld() })

  it('registers a key bundle (version 1, ACTIVE, format 2); idempotent on retry; server fingerprint == client fingerprint', async () => {
    const b = await nb()
    const a = await w.keys.register(w.alice.id, body(b, { algorithm: 'ECDH-P256' }))
    expect(a).toMatchObject({ version: 1, status: 'ACTIVE', userId: w.alice.id, created: true, keyFormat: 2, signingPublicKey: b.signingPublicKey })
    expect(a.fingerprint).toBe(await C.bundleFingerprint(b.ecdhPublicKey, b.signingPublicKey)) // cross-implementation agreement
    const again = await w.keys.register(w.alice.id, body(b))
    expect(again.id).toBe(a.id); expect(again.created).toBe(false)
    expect(await w.prisma.userPublicKey.count({ where: { userId: w.alice.id } })).toBe(1)
  })

  it('a signing key is mandatory, must be valid, and must differ from the key-agreement key (key separation)', async () => {
    const b = await nb()
    await expect(w.keys.register(w.alice.id, { publicKey: b.ecdhPublicKey })).rejects.toThrow(BadRequestException)
    await expect(w.keys.register(w.alice.id, body(b, { signingPublicKey: b.ecdhPublicKey }))).rejects.toThrow(/different/)
    const off = C.unb64(b.signingPublicKey); off[40] ^= 0xff
    await expect(w.keys.register(w.alice.id, body(b, { signingPublicKey: C.b64(off) }))).rejects.toThrow(/valid P-256/)
    expect(await w.prisma.userPublicKey.count({})).toBe(0)
  })

  it('rejects private keys, bad algorithms, malformed and off-curve keys', async () => {
    const b = await nb()
    await expect(w.keys.register(w.alice.id, body(b, { privateKeyJwk: b.ecdhPrivateKeyJwk }))).rejects.toThrow(/Private key/)
    await expect(w.keys.register(w.alice.id, body(b, { jwk: {} }))).rejects.toThrow(BadRequestException)
    await expect(w.keys.register(w.alice.id, body(b, { algorithm: 'RSA' }))).rejects.toThrow(/algorithm/)
    await expect(w.keys.register(w.alice.id, body(b, { publicKey: 'AAAA' }))).rejects.toThrow(BadRequestException)
    await expect(w.keys.register(w.alice.id, body(b, { publicKey: 123 as any }))).rejects.toThrow(BadRequestException)
    const off = C.unb64(b.ecdhPublicKey); off[40] ^= 0xff
    await expect(w.keys.register(w.alice.id, body(b, { publicKey: C.b64(off) }))).rejects.toThrow(/valid P-256/)
    const comp = C.unb64(b.ecdhPublicKey); comp[0] = 2
    await expect(w.keys.register(w.alice.id, body(b, { publicKey: C.b64(comp) }))).rejects.toThrow(BadRequestException)
    expect(await w.prisma.userPublicKey.count({})).toBe(0)
  })

  it('never replaces an ACTIVE key via register (must use authenticated rotation)', async () => {
    await w.keys.register(w.alice.id, body(await nb()))
    await expect(w.keys.register(w.alice.id, body(await nb()))).rejects.toThrow(ConflictException)
  })

  it('owner is taken from the session; listMine is scoped', async () => {
    const ka = await nb(), kb = await nb()
    await w.keys.register(w.alice.id, body(ka)); await w.keys.register(w.bob.id, body(kb))
    expect((await w.keys.listMine(w.alice.id)).map((k: any) => k.publicKey)).toEqual([ka.ecdhPublicKey])
    expect((await w.keys.listMine(w.bob.id)).map((k: any) => k.publicKey)).toEqual([kb.ecdhPublicKey])
    await expect(w.keys.register(w.eve.id, body(await nb(), { userId: w.alice.id }))).resolves.toMatchObject({ userId: w.eve.id })
  })

  it('rotation requires the account password, retires the old key, bumps the version, is audited, never reuses a key; peers are notified', async () => {
    const k1 = await nb(), k2 = await nb()
    const first = await w.keys.register(w.alice.id, body(k1))
    await expect(w.keys.rotate(w.alice.id, body(k2))).rejects.toThrow(BadRequestException)
    await expect(w.keys.rotate(w.alice.id, body(k2, { currentPassword: 'wrong' }))).rejects.toThrow(UnauthorizedException)
    const second = await w.keys.rotate(w.alice.id, body(k2, { currentPassword: PASSWORD }))
    expect(second).toMatchObject({ version: 2, status: 'ACTIVE', keyFormat: 2 })
    expect((await w.keys.listMine(w.alice.id)).find((k: any) => k.id === first.id)).toMatchObject({ status: 'ROTATED' })
    expect(await w.prisma.userPublicKey.count({ where: { userId: w.alice.id, status: 'ACTIVE' } })).toBe(1)
    expect((await w.prisma.auditLog.findMany({})).map((e: any) => e.eventType)).toEqual(expect.arrayContaining(['KEY_REGISTERED', 'KEY_STEP_UP_FAILED', 'KEY_ROTATED']))
    await expect(w.keys.rotate(w.alice.id, body(k1, { currentPassword: PASSWORD }))).rejects.toThrow(ConflictException)
    // Bob shares conversations with Alice (direct + group); Carol only the group; Eve none
    const n = await w.prisma.notification.findMany({ where: { type: 'KEY_CHANGED' } })
    expect(n.map((x: any) => x.userId).sort()).toEqual([w.bob.id, w.carol.id].sort())
    expect(n[0].message).toMatch(/rotated/); expect(JSON.parse(n[0].metadata)).toEqual({ peerId: w.alice.id })
  })

  it('revocation: password required, other users cannot revoke, envelopes stop being served, peers notified', async () => {
    const key = await w.keys.register(w.bob.id, body(await nb()))
    await expect(w.keys.revoke(w.alice.id, key.id, { currentPassword: PASSWORD })).rejects.toThrow(NotFoundException)
    await expect(w.keys.revoke(w.bob.id, key.id, {})).rejects.toThrow(BadRequestException)
    await expect(w.keys.revoke(w.bob.id, key.id, { currentPassword: 'nope' })).rejects.toThrow(UnauthorizedException)
    await w.prisma.mediaKeyEnvelope.create({ data: { mediaId: 'm', recipientId: w.bob.id, recipientKeyId: key.id, algorithm: 'x', ephemeralPublicKey: 'x', salt: 'x', iv: 'x', wrappedKey: 'x' } })
    const res = await w.keys.revoke(w.bob.id, key.id, { currentPassword: PASSWORD, reason: 'lost laptop' })
    expect(res).toMatchObject({ status: 'REVOKED', revokedEnvelopes: 1 })
    expect((await w.prisma.mediaKeyEnvelope.findMany({}))[0].status).toBe('REVOKED')
    await expect(w.keys.getActiveForUser(w.alice.id, w.bob.id)).rejects.toThrow(NotFoundException)
    expect((await w.prisma.notification.findMany({ where: { type: 'KEY_CHANGED' } })).some((x: any) => /revoked/.test(x.message))).toBe(true)
    await expect(w.keys.register(w.bob.id, body(await nb()))).resolves.toMatchObject({ version: 2 })
    await expect(w.keys.revoke(w.bob.id, 'not-a-uuid', { currentPassword: PASSWORD })).rejects.toThrow(BadRequestException)
  })

  it('public-key lookup is limited to people you share a conversation with and returns only public fields', async () => {
    const kb = await nb()
    await w.keys.register(w.bob.id, body(kb)); await w.keys.register(w.eve.id, body(await nb()))
    const got: any = await w.keys.getActiveForUser(w.alice.id, w.bob.id)
    expect(got.publicKey).toBe(kb.ecdhPublicKey); expect(got.signingPublicKey).toBe(kb.signingPublicKey)
    expect(JSON.stringify(got)).not.toMatch(/private|jwk/i)
    await expect(w.keys.getActiveForUser(w.alice.id, w.eve.id)).rejects.toThrow(NotFoundException)
  })

  it('conversation key lookup requires membership and reports members without keys', async () => {
    await w.keys.register(w.alice.id, body(await nb())); await w.keys.register(w.bob.id, body(await nb()))
    const r = await w.keys.getForConversation(w.alice.id, w.group.id)
    expect(r.keys.map((k: any) => k.user.id).sort()).toEqual([w.alice.id, w.bob.id].sort())
    expect(r.missing.map((m: any) => m.id)).toEqual([w.carol.id])
    await expect(w.keys.getForConversation(w.eve.id, w.group.id)).rejects.toThrow(ForbiddenException)
  })

  it('database-level rule: a second ACTIVE key for a user is impossible even if the service is bypassed', async () => {
    await w.keys.register(w.alice.id, body(await nb()))
    await expect(w.prisma.userPublicKey.create({ data: { userId: w.alice.id, version: 9, publicKey: 'x', fingerprint: 'y' } })).rejects.toMatchObject({ code: 'P2002' })
  })

  describe('encrypted key backup storage', () => {
    const blobFor = async (userId: string) => C.createBackup([{ keyId: 'k', ecdhJwk: {}, signingJwk: {} }], 'correct horse battery staple', userId)
    it('stores ONLY the opaque encrypted blob, bound to the caller\'s ACTIVE key; one per user; audited', async () => {
      const key = await w.keys.register(w.alice.id, body(await nb()))
      const blob = await blobFor(w.alice.id)
      await expect(w.keys.putBackup(w.alice.id, { keyId: key.id, blob })).resolves.toMatchObject({ stored: true })
      await w.keys.putBackup(w.alice.id, { keyId: key.id, blob: await blobFor(w.alice.id) }) // replace, not append
      expect(await w.prisma.keyBackup.count({})).toBe(1)
      expect(await w.keys.getBackup(w.alice.id)).toMatchObject({ keyId: key.id, blob: { v: 1, kdf: { name: 'argon2id' } } })
      expect((await w.prisma.auditLog.findMany({})).map((e: any) => e.eventType)).toEqual(expect.arrayContaining(['KEY_BACKUP_UPLOADED', 'KEY_BACKUP_FETCHED']))
    })
    it('is private: other users get nothing; someone else\'s key id is refused; missing backup is 404', async () => {
      const key = await w.keys.register(w.alice.id, body(await nb())); await w.keys.register(w.bob.id, body(await nb()))
      await w.keys.putBackup(w.alice.id, { keyId: key.id, blob: await blobFor(w.alice.id) })
      await expect(w.keys.getBackup(w.bob.id)).rejects.toThrow(NotFoundException)
      await expect(w.keys.putBackup(w.bob.id, { keyId: key.id, blob: await blobFor(w.bob.id) })).rejects.toThrow(NotFoundException)
    })
    it('rejects anything that is not a well-formed encrypted backup (stray fields, raw keys, weak/huge KDF params)', async () => {
      const key = await w.keys.register(w.alice.id, body(await nb()))
      const good: any = await blobFor(w.alice.id)
      const bad = [
        { ...good, privateKeyJwk: { d: 'x' } }, { ...good, kdf: { ...good.kdf, m: 1 } }, { ...good, kdf: { ...good.kdf, m: 1 << 30 } },
        { ...good, kdf: { ...good.kdf, t: 1 } }, { ...good, kdf: { ...good.kdf, extra: 1 } }, { ...good, kdf: { ...good.kdf, name: 'pbkdf2' } },
        { ...good, iv: 'AAAA' }, { ...good, ct: 'short' }, { ...good, ct: '!!!'.repeat(40) }, { ...good, v: 2 }, null, 'x',
      ]
      for (const blob of bad) await expect(w.keys.putBackup(w.alice.id, { keyId: key.id, blob })).rejects.toThrow(BadRequestException)
      expect(await w.prisma.keyBackup.count({})).toBe(0)
    })
  })

  it('server canonical manifest is byte-identical to the client implementation', async () => {
    const m = { mediaId: 'm1', conversationId: 'c1', senderId: 'a', senderKeyId: 'k', ciphertextSha256: 'ab'.repeat(32), plaintextSize: 5, filename: 'f.bin', mimeType: 'a/b', signedAt: '2026-11-17T10:00:00.000Z', recipients: [{ userId: 'b', keyId: 'kb' }, { userId: 'a', keyId: 'k' }] }
    expect(Buffer.from(C.canonicalManifest(m)).equals(canonicalManifest(m))).toBe(true)
  })
})
