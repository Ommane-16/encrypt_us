import { BadRequestException } from '@nestjs/common'
import { createPublicKey } from 'crypto'

export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

export const ENVELOPE_VERSION = 1
export const WRAP_ALGORITHM = 'ECDH-P256+HKDF-SHA256+AES-256-GCM'
export const KEY_ALGORITHM = 'ECDH-P256'
export const FILE_ALGORITHM = 'AES-256-GCM-CHUNKED-V1'
export const CHUNK_SIZE = 1024 * 1024
export const GCM_TAG = 16

export function assertUuid(v: unknown, field: string): string {
  if (typeof v !== 'string' || !UUID_RE.test(v)) throw new BadRequestException(`${field} must be a UUID`)
  return v.toLowerCase()
}

/** Canonical standard-base64 of exactly `bytes` bytes; returns the decoded buffer. */
export function canonicalB64(v: unknown, bytes: number, field: string): Buffer {
  if (typeof v !== 'string' || v.length !== Math.ceil(bytes / 3) * 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(v)) {
    throw new BadRequestException(`${field} is not valid base64 of ${bytes} bytes`)
  }
  const buf = Buffer.from(v, 'base64')
  if (buf.length !== bytes || buf.toString('base64') !== v) {
    throw new BadRequestException(`${field} is not valid base64 of ${bytes} bytes`)
  }
  return buf
}

const SPKI_P256_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex')

/** Validates an uncompressed P-256 point (65 bytes, 0x04 prefix, ON the curve). Public data only. */
export function validateP256PublicKey(v: unknown, field = 'publicKey'): Buffer {
  const raw = canonicalB64(v, 65, field)
  if (raw[0] !== 0x04) throw new BadRequestException(`${field} must be an uncompressed P-256 point`)
  try {
    createPublicKey({ key: Buffer.concat([SPKI_P256_PREFIX, raw]), format: 'der', type: 'spki' })
  } catch {
    throw new BadRequestException(`${field} is not a valid P-256 public key`)
  }
  return raw
}

export interface EnvelopeInput {
  recipientId: string
  recipientKeyId: string
  envelopeVersion: number
  algorithm: string
  ephemeralPublicKey: string
  salt: string
  iv: string
  wrappedKey: string
}

/** Shape/format validation only. The server cannot (and must not be able to) check the wrapped bytes. */
export function validateEnvelopeInput(e: any, idx = 0): EnvelopeInput {
  const f = (n: string) => `envelopes[${idx}].${n}`
  if (!e || typeof e !== 'object') throw new BadRequestException(`${f('')} must be an object`)
  if (e.envelopeVersion !== ENVELOPE_VERSION) throw new BadRequestException(`Unsupported envelope version in ${f('envelopeVersion')}`)
  if (e.algorithm !== WRAP_ALGORITHM) throw new BadRequestException(`Unsupported wrap algorithm in ${f('algorithm')}`)
  validateP256PublicKey(e.ephemeralPublicKey, f('ephemeralPublicKey'))
  canonicalB64(e.salt, 32, f('salt'))
  canonicalB64(e.iv, 12, f('iv'))
  canonicalB64(e.wrappedKey, 32 + GCM_TAG, f('wrappedKey'))
  return {
    recipientId: assertUuid(e.recipientId, f('recipientId')),
    recipientKeyId: assertUuid(e.recipientKeyId, f('recipientKeyId')),
    envelopeVersion: ENVELOPE_VERSION,
    algorithm: WRAP_ALGORITHM,
    ephemeralPublicKey: e.ephemeralPublicKey,
    salt: e.salt,
    iv: e.iv,
    wrappedKey: e.wrappedKey,
  }
}

export function expectedCiphertextSize(plaintextLength: number): number {
  return 8 + plaintextLength + Math.max(1, Math.ceil(plaintextLength / CHUNK_SIZE)) * GCM_TAG
}

export const isUniqueViolation = (err: any) => err?.code === 'P2002'
