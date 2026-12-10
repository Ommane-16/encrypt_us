import { describe, it, expect } from 'vitest'
import * as C from '../src/index'

const subtle = globalThis.crypto.subtle
const mk = async () => {
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return { priv: kp.privateKey, pub: C.b64(new Uint8Array(await subtle.exportKey('raw', kp.publicKey))) }
}
const manifest = (over: Partial<C.MessageManifest> = {}): C.MessageManifest => ({ messageId: 'm1', conversationId: 'c1', senderId: 's1', senderKeyId: 'k1', ciphertextSha256: 'a'.repeat(64), signedAt: '2026-01-01T00:00:00.000Z', replyToId: null, recipients: [{ userId: 'b', keyId: 'y' }, { userId: 'a', keyId: 'x' }], ...over })

describe('E2EE message encryption', () => {
  const aad = C.messageAad('c1', 'm1', 's1', 'k1')
  it('round-trips unicode and is bound to its AAD (conversation, message, sender, key)', async () => {
    const key = C.generateFek(), text = 'héllo 🔒 — 你好'
    const e = await C.encryptMessage(text, key, aad)
    expect(await C.decryptMessage(e.ciphertext, e.iv, key, aad)).toBe(text)
    for (const bad of [C.messageAad('c2', 'm1', 's1', 'k1'), C.messageAad('c1', 'm2', 's1', 'k1'), C.messageAad('c1', 'm1', 's2', 'k1'), C.messageAad('c1', 'm1', 's1', 'k2')])
      await expect(C.decryptMessage(e.ciphertext, e.iv, key, bad)).rejects.toBeTruthy()
    await expect(C.decryptMessage(e.ciphertext, e.iv, C.generateFek(), aad)).rejects.toBeTruthy()
    const t = C.unb64(e.ciphertext); t[5] ^= 1
    await expect(C.decryptMessage(C.b64(t), e.iv, key, aad)).rejects.toBeTruthy()
  })
  it('uses a fresh IV per message and pads lengths into 64-byte buckets', async () => {
    const key = C.generateFek(), a = await C.encryptMessage('hi', key, aad), b = await C.encryptMessage('hi', key, aad)
    expect(a.iv).not.toBe(b.iv); expect(a.ciphertext).not.toBe(b.ciphertext)
    const len = async (t: string) => C.unb64((await C.encryptMessage(t, key, aad)).ciphertext).length
    expect(await len('a')).toBe(await len('a'.repeat(50))) // same bucket
    expect(await len('a'.repeat(61))).toBeGreaterThan(await len('a'))
    expect(await len('a')).toBe(64 + 16)
  })
  it('rejects over-long messages', async () => {
    await expect(C.encryptMessage('x'.repeat(C.MAX_MESSAGE_CHARS + 1), C.generateFek(), aad)).rejects.toBeTruthy()
  })
})

describe('message manifest signatures', () => {
  it('verifies, and every field is covered by the signature', async () => {
    const k = await mk(), m = manifest(), sig = await C.signMessageManifest(m, k.priv)
    expect(await C.verifyMessageManifest(m, sig, k.pub)).toBe(true)
    expect(await C.verifyMessageManifest(manifest({ recipients: [...m.recipients].reverse() }), sig, k.pub)).toBe(true) // recipient order is canonicalised
    const variants: Array<Partial<C.MessageManifest>> = [{ messageId: 'x' }, { conversationId: 'x' }, { senderId: 'x' }, { senderKeyId: 'x' }, { ciphertextSha256: 'b'.repeat(64) }, { signedAt: '2026-01-02T00:00:00.000Z' }, { replyToId: 'r' }, { recipients: [{ userId: 'a', keyId: 'x' }] }]
    for (const v of variants) expect(await C.verifyMessageManifest(manifest(v), sig, k.pub), JSON.stringify(v)).toBe(false)
    expect(await C.verifyMessageManifest(m, sig, (await mk()).pub)).toBe(false)
    expect(await C.verifyMessageManifest(m, 'not-base64!!', k.pub)).toBe(false)
  })
  it('refuses to canonicalise values with newlines (field injection)', () => {
    expect(() => C.canonicalMessageManifest(manifest({ senderId: 'a\nrecipients=evil' }))).toThrow()
  })
  it('is domain-separated from media manifests', () => {
    expect(new TextDecoder().decode(C.canonicalMessageManifest(manifest()))).toMatch(/^encryptus-message-manifest-v1\n/)
  })
})
