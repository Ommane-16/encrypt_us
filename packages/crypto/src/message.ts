/**
 * End-to-end encrypted text messages. NO new cryptography: a message is a tiny "file" protected with the same primitives as media.
 *   - fresh random 256-bit message key per message, AES-256-GCM, 96-bit random IV, AAD binds conversation/message/sender/sender-key;
 *   - the key is wrapped to every recipient key with the existing ECDH-P256 + HKDF + AES-GCM envelope (context = messageId|user|key);
 *   - the sender signs a canonical manifest (ciphertext hash + recipient key set) with the ECDSA-P256 signing key.
 * No forward secrecy / post-compromise security (no ratchet): compromise of a long-term private key exposes the messages
 * wrapped to it. See docs/MESSAGING.md.
 */
import { b64, unb64, sha256Hex, assertValidPublicKey } from './index'

const subtle = globalThis.crypto.subtle
const enc = new TextEncoder(), dec = new TextDecoder()
const bs = (u: Uint8Array) => u as unknown as BufferSource
export const MESSAGE_VERSION = 1
export const MAX_MESSAGE_CHARS = 8000
const PAD = 64

export interface MessageManifest {
  messageId: string; conversationId: string; senderId: string; senderKeyId: string
  ciphertextSha256: string; signedAt: string; replyToId: string | null
  recipients: Array<{ userId: string; keyId: string }>
}
export function canonicalMessageManifest(m: MessageManifest): Uint8Array {
  const f = (k: string, v: string) => { if (/[\r\n]/.test(v)) throw new Error('invalid manifest value'); return `${k}=${v}` }
  const rec = [...m.recipients].map((r) => `${r.userId}:${r.keyId}`).sort().join(',')
  return enc.encode([
    'encryptus-message-manifest-v1', f('messageId', m.messageId), f('conversationId', m.conversationId), f('senderId', m.senderId), f('senderKeyId', m.senderKeyId),
    f('ciphertextSha256', m.ciphertextSha256), f('signedAt', m.signedAt), f('replyToId', m.replyToId ?? ''), f('recipients', rec),
  ].join('\n'))
}
export async function signMessageManifest(m: MessageManifest, signingPrivateKey: CryptoKey): Promise<string> {
  return b64(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingPrivateKey, bs(canonicalMessageManifest(m)))))
}
export async function verifyMessageManifest(m: MessageManifest, signatureB64: string, signingPublicKey: string): Promise<boolean> {
  try {
    const sig = unb64(signatureB64); if (sig.length !== 64) return false
    await assertValidPublicKey(signingPublicKey)
    const key = await subtle.importKey('raw', bs(unb64(signingPublicKey)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, bs(sig), bs(canonicalMessageManifest(m)))
  } catch { return false }
}

export const messageAad = (conversationId: string, messageId: string, senderId: string, senderKeyId: string) =>
  enc.encode(`encryptus-msg-v1|${conversationId}|${messageId}|${senderId}|${senderKeyId}`)

/** Length-hiding padding to a multiple of 64 bytes: [u32 length][utf-8][zero padding]. */
function pad(text: string): Uint8Array {
  const body = enc.encode(text); if (text.length > MAX_MESSAGE_CHARS) throw new Error('message too long')
  const total = Math.ceil((4 + body.length) / PAD) * PAD, out = new Uint8Array(total)
  new DataView(out.buffer).setUint32(0, body.length); out.set(body, 4); return out
}
function unpad(p: Uint8Array): string {
  const n = new DataView(p.buffer, p.byteOffset, p.byteLength).getUint32(0)
  if (n > p.length - 4) throw new Error('bad padding'); return dec.decode(p.subarray(4, 4 + n))
}
export async function encryptMessage(text: string, key: Uint8Array, aad: Uint8Array): Promise<{ iv: string; ciphertext: string; ciphertextSha256: string }> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12))
  const k = await subtle.importKey('raw', bs(key), 'AES-GCM', false, ['encrypt'])
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: bs(iv), additionalData: bs(aad) }, k, bs(pad(text))))
  return { iv: b64(iv), ciphertext: b64(ct), ciphertextSha256: await sha256Hex(ct) }
}
export async function decryptMessage(ciphertextB64: string, ivB64: string, key: Uint8Array, aad: Uint8Array): Promise<string> {
  const k = await subtle.importKey('raw', bs(key), 'AES-GCM', false, ['decrypt'])
  return unpad(new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: bs(unb64(ivB64)), additionalData: bs(aad) }, k, bs(unb64(ciphertextB64)))))
}
