/**
 * Transfer protocol math (v1). MUST stay identical to packages/transfer/src/protocol.ts (cross-checked by transfer.protocol.spec.ts).
 * Object = 8-byte nonce prefix || chunks of (1 MiB + 16-byte tag). Part k carries encryption chunk k (part 0 also carries the prefix).
 */
import { createHash } from 'crypto'
import { CHUNK_SIZE, GCM_TAG, expectedCiphertextSize } from '../common/validation.js'

export const NONCE_PREFIX = 8
const step = CHUNK_SIZE + GCM_TAG
export const partCount = (plaintextSize: number) => Math.max(1, Math.ceil(plaintextSize / CHUNK_SIZE))
export const totalCiphertextSize = (plaintextSize: number) => expectedCiphertextSize(plaintextSize)
export const partStart = (k: number) => (k === 0 ? 0 : NONCE_PREFIX + k * step)
export const partEnd = (k: number, plaintextSize: number) => Math.min(totalCiphertextSize(plaintextSize), NONCE_PREFIX + (k + 1) * step)
export const partLength = (k: number, plaintextSize: number) => partEnd(k, plaintextSize) - partStart(k)
export const isSha256Hex = (s: unknown): s is string => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s)

export function partsDigestRoot(partHashes: string[]): string {
  if (partHashes.length === 0 || !partHashes.every(isSha256Hex)) throw new Error('invalid part digests')
  return createHash('sha256').update(`encryptus-parts-v1\n${partHashes.length}\n${partHashes.join('\n')}`).digest('hex')
}
