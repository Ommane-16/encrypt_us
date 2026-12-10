/**
 * Shared transfer-protocol definitions (v1). The stored object is exactly the V1 ciphertext produced by
 * `createEncryptStream` (8-byte nonce prefix || chunks of 1 MiB+16). It is uploaded in "parts":
 *   part 0   = prefix || chunk 0     (8 + 1 MiB + 16 bytes, or less for a short file)
 *   part k>0 = chunk k               (1 MiB + 16 bytes, last part shorter)
 * so part k always carries encryption chunk k, which is what makes "server-acknowledged parts" equal "server-acknowledged chunks"
 * for `beginResumableEncryption({ serverAckedChunks })`.
 * The upload is bound by `partsRoot` = SHA-256 over the ordered per-part SHA-256 digests (WebCrypto-computable incrementally).
 */
import { CHUNK_SIZE, TAG_SIZE, NONCE_PREFIX_SIZE, expectedCiphertextSize } from '@encryptus/crypto'

export const PROTOCOL_VERSION = 1
const step = () => CHUNK_SIZE + TAG_SIZE

export const partCount = (plaintextSize: number) => Math.max(1, Math.ceil(plaintextSize / CHUNK_SIZE))
export const totalCiphertextSize = (plaintextSize: number) => expectedCiphertextSize(plaintextSize)
export const partStart = (k: number) => (k === 0 ? 0 : NONCE_PREFIX_SIZE + k * step())
export const partEnd = (k: number, plaintextSize: number) => Math.min(totalCiphertextSize(plaintextSize), NONCE_PREFIX_SIZE + (k + 1) * step())
export const partLength = (k: number, plaintextSize: number) => partEnd(k, plaintextSize) - partStart(k)
export const isSha256Hex = (s: unknown): s is string => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s)

export async function partsDigestRoot(partHashes: string[]): Promise<string> {
  if (partHashes.length === 0 || !partHashes.every(isSha256Hex)) throw new Error('invalid part digests')
  const data = new TextEncoder().encode(`encryptus-parts-v1\n${partHashes.length}\n${partHashes.join('\n')}`)
  const d = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', data as unknown as BufferSource))
  return Array.from(d, (x) => x.toString(16).padStart(2, '0')).join('')
}

export interface UploadStatus {
  state: 'open' | 'complete'
  uploadId: string
  plaintextSize: number
  ciphertextSize: number
  partCount: number
  /** number of leading parts 0..n-1 all received (feeds serverAckedChunks) */
  ackedContiguous: number
  /** sha256 hex of each received part, by index */
  partHashes: Record<string, string>
  expiresAt: number
  partsRoot?: string
}
