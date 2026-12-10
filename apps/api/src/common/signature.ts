import { createHash, createPublicKey, verify } from 'crypto'
import { BadRequestException } from '@nestjs/common'
import { validateP256PublicKey } from './validation.js'

/** v2 binds `partsRoot`; v1 (whole-file `ciphertextSha256`) still verifies for legacy rows. MUST match packages/crypto. */
const SPKI_P256_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex')

export interface MediaManifest {
  mediaId: string; conversationId: string; senderId: string; senderKeyId: string
  partsRoot?: string; ciphertextSha256?: string
  plaintextSize: number; filename: string; mimeType: string
  signedAt: string
  recipients: Array<{ userId: string; keyId: string }>
}

/** MUST stay byte-identical to packages/crypto canonicalManifest (cross-checked by a test). */
export function canonicalManifest(m: MediaManifest): Buffer {
  const f = (k: string, v: string | number) => {
    const s = String(v)
    if (/[\r\n]/.test(s)) throw new BadRequestException('Invalid manifest value')
    return `${k}=${s}`
  }
  const v2 = m.partsRoot !== undefined
  if (v2 === (m.ciphertextSha256 !== undefined)) throw new BadRequestException('Invalid manifest digest')
  const rec = [...m.recipients].map((r) => `${r.userId}:${r.keyId}`).sort().join(',')
  return Buffer.from([
    `encryptus-media-manifest-v${v2 ? 2 : 1}`,
    f('mediaId', m.mediaId), f('conversationId', m.conversationId), f('senderId', m.senderId), f('senderKeyId', m.senderKeyId),
    v2 ? f('partsRoot', m.partsRoot!) : f('ciphertextSha256', m.ciphertextSha256!), f('plaintextSize', m.plaintextSize), f('filename', m.filename), f('mimeType', m.mimeType),
    f('signedAt', m.signedAt), f('recipients', rec),
  ].join('\n'), 'utf8')
}

/** Defence in depth: the server refuses to store a manifest that does not verify. Clients still verify for themselves. */
export function verifyManifestSignature(m: MediaManifest, signatureB64: string, signingPublicKey: string): boolean {
  try {
    const sig = Buffer.from(signatureB64, 'base64')
    if (sig.length !== 64 || sig.toString('base64') !== signatureB64) return false
    const raw = validateP256PublicKey(signingPublicKey, 'signingPublicKey')
    const key = createPublicKey({ key: Buffer.concat([SPKI_P256_PREFIX, raw]), format: 'der', type: 'spki' })
    return verify('sha256', canonicalManifest(m), { key, dsaEncoding: 'ieee-p1363' }, sig)
  } catch { return false }
}

/** Format-2 key fingerprint: SHA-256 over a domain tag, the ECDH key and the signing key. */
export function bundleFingerprint(ecdhRaw: Buffer, signingRaw?: Buffer | null): string {
  const h = createHash('sha256')
  if (!signingRaw) return h.update(ecdhRaw).digest('hex')
  return h.update(Buffer.concat([Buffer.from('encryptus-key-bundle-v1'), Buffer.from([0]), ecdhRaw, signingRaw])).digest('hex')
}

export const sanitizeFilename = (name: string) => (name.split(/[\\/]/).pop() || '').replace(/[^\w.-]/g, '_').slice(0, 255)

// ── message manifests (E2EE text messages). MUST match packages/crypto/src/message.ts ──
export interface MessageManifest { messageId: string; conversationId: string; senderId: string; senderKeyId: string; ciphertextSha256: string; signedAt: string; replyToId: string | null; recipients: Array<{ userId: string; keyId: string }> }
export function canonicalMessageManifest(m: MessageManifest): Buffer {
  const f = (k: string, v: string) => { if (/[\r\n]/.test(v)) throw new BadRequestException('Invalid manifest value'); return `${k}=${v}` }
  const rec = [...m.recipients].map((r) => `${r.userId}:${r.keyId}`).sort().join(',')
  return Buffer.from(['encryptus-message-manifest-v1', f('messageId', m.messageId), f('conversationId', m.conversationId), f('senderId', m.senderId), f('senderKeyId', m.senderKeyId),
    f('ciphertextSha256', m.ciphertextSha256), f('signedAt', m.signedAt), f('replyToId', m.replyToId ?? ''), f('recipients', rec)].join('\n'), 'utf8')
}
export function verifyMessageSignature(m: MessageManifest, signatureB64: string, signingPublicKey: string): boolean {
  try {
    const sig = Buffer.from(signatureB64, 'base64')
    if (sig.length !== 64 || sig.toString('base64') !== signatureB64) return false
    const raw = validateP256PublicKey(signingPublicKey, 'signingPublicKey')
    const key = createPublicKey({ key: Buffer.concat([SPKI_P256_PREFIX, raw]), format: 'der', type: 'spki' })
    return verify('sha256', canonicalMessageManifest(m), { key, dsaEncoding: 'ieee-p1363' }, sig)
  } catch { return false }
}
