import { randomUUID } from 'crypto'
import * as os from 'os'
import * as path from 'path'
import * as fs from 'fs'
import * as bcrypt from 'bcrypt'
import { createFakePrisma } from './fake-prisma'
import { KeysService } from '../src/keys/keys.service'
import { MediaE2eeService } from '../src/media/media-e2ee.service'
import { MediaService } from '../src/media/media.service'
import { ConversationsService } from '../src/conversations/conversations.service'
import http from 'http'
import { Readable } from 'stream'
import { UploadService } from '../../../packages/transfer/src/server'
import { createTransferHandler } from '../../../packages/transfer/src/http'
import { uploadBlob, downloadAndDecrypt } from '@encryptus/transfer'
import { LocalBlobStore } from '../src/transfer/blob-store'
import { parseRange } from '../src/transfer/range'
import { OrganizationsService } from '../src/organizations/organizations.service'
import type { TransferService } from '../src/transfer/transfer.service'
import type { E2eeApi } from '../../web/src/e2ee/client'
import * as C from '@encryptus/crypto'

export const PASSWORD = 'correct-horse-battery'

/** Wraps a service-level object handle (the REAL authorization logic) as a Range-capable fetch, like the HTTP layer does. */
export const serviceFetch = (resolve: () => Promise<{ size: number; etag: string; open(s: number, e: number): NodeJS.ReadableStream }>): typeof fetch =>
  async (_url, init) => {
    try {
      const obj = await resolve()
      const range = parseRange((init?.headers as any)?.range ?? (init?.headers as any)?.Range, obj.size)
      const [s, e] = range ? [range.start, range.end] : [0, obj.size - 1]
      return new Response(Readable.toWeb(obj.open(s, e) as Readable) as any, {
        status: range ? 206 : 200,
        headers: { 'content-length': String(e - s + 1), 'content-range': `bytes ${s}-${e}/${obj.size}`, etag: `"${obj.etag}"` },
      })
    } catch (err: any) {
      const status = typeof err?.getStatus === 'function' ? err.getStatus() : 500
      return new Response(JSON.stringify(typeof err?.getResponse === 'function' ? err.getResponse() : { message: String(err?.message) }), { status })
    }
  }

/**
 * Test transfer environment: the package's REAL chunk-protocol server (UploadService + HTTP handler) on a local port, and a
 * `TransferService` stand-in that exposes its completed objects to MediaE2eeService/MediaService. The PostgreSQL-backed
 * production TransferService is covered end to end in src/transfer/*.integration.pg.spec.ts.
 */
export async function makeTransferEnv() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'encryptus-xfer-'))
  const upl = new UploadService({ root }); await upl.init()
  const handler = createTransferHandler({ service: upl, authenticate: async (req: any) => (req.headers['x-user'] as string) ?? null, authorizeDownload: async () => false })
  const server = http.createServer((q, r) => { handler(q, r) })
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  const baseUrl = `http://127.0.0.1:${(server.address() as any).port}`
  const attached = new Map<string, string>()
  const transfer = {
    blobs: new LocalBlobStore(root),
    getCompleted: async (userId: string, id: string) => {
      const m = await upl.getObject(id)
      if (!m || m.userId !== userId) return null
      return { id, ownerId: m.userId, partsRoot: m.partsRoot, plaintextSize: m.plaintextSize, ciphertextSize: m.ciphertextSize, storageKey: `objects/${id}.bin`, status: attached.has(id) ? 'ATTACHED' : 'COMPLETE' }
    },
    attach: async (_tx: any, _userId: string, id: string, mediaId: string) => { if (attached.has(id)) throw new Error('UPLOAD_NOT_READY'); attached.set(id, mediaId) },
  } as unknown as TransferService
  return { root, upl, baseUrl, transfer, objectPath: (storageKey: string) => path.join(root, storageKey), close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()) }) }
}

export async function makeWorld() {
  const prisma = createFakePrisma()
  const xfer = await makeTransferEnv()
  const keys = new KeysService(prisma)
  const e2ee = new MediaE2eeService(prisma, xfer.transfer, new OrganizationsService(prisma as any))
  const media = new MediaService(prisma, xfer.transfer, new OrganizationsService(prisma as any))
  const conv = new ConversationsService(prisma, { erase: async () => undefined, attach: async (m: any[]) => m, send: async () => { throw new Error('n/a') } } as any, { publish: async () => undefined } as any)

  const hash = await bcrypt.hash(PASSWORD, 4)
  const user = async (name: string) =>
    prisma.user.create({ data: { id: randomUUID(), email: `${name}@example.test`, username: name, name, passwordHash: hash } })
  const [alice, bob, carol, eve] = [await user('alice'), await user('bob'), await user('carol'), await user('eve')]

  const mkConv = async (type: string, members: any[]) =>
    prisma.conversation.create({
      data: { id: randomUUID(), type, name: type === 'DIRECT' ? null : 'Project' },
    }).then(async (c: any) => {
      for (const m of members) await prisma.conversationMember.create({ data: { conversationId: c.id, userId: m.id } })
      return c
    })
  const direct = await mkConv('DIRECT', [alice, bob])
  const group = await mkConv('GROUP', [alice, bob, carol])
  const outsider = await mkConv('DIRECT', [carol, eve]) // eve shares NO conversation with alice/bob

  /** Transport adapter running the REAL server services as a given authenticated user. */
  const apiFor = (userId: string, o: { wrapFetch?: (f: typeof fetch) => typeof fetch } = {}): E2eeApi => ({
    getMyKeys: () => keys.listMine(userId) as any,
    registerKey: (b) => keys.register(userId, { ...b, algorithm: 'ECDH-P256' }) as any,
    rotateKey: (b, currentPassword) => keys.rotate(userId, { ...b, currentPassword }) as any,
    getActiveKey: (peerId) => keys.getActiveForUser(userId, peerId) as any,
    getConversationKeys: (id) => keys.getForConversation(userId, id) as any,
    getBackup: async () => { try { return (await keys.getBackup(userId)) as any } catch (e: any) { if (e?.status === 404) return null; throw e } },
    putBackup: async (keyId, blob) => { await keys.putBackup(userId, { keyId, blob }) },
    uploadObject: (blob, uo) => uploadBlob(blob, { ...uo, fetch: o.wrapFetch?.(fetch), baseUrl: xfer.baseUrl, requestInit: () => ({ headers: { 'x-user': userId } }), retry: { attempts: 3, baseDelayMs: 5 } }),
    finalizeE2ee: (metadata) => e2ee.finalize(userId, JSON.parse(JSON.stringify(metadata))) as any,
    sendSecureMessage: async () => { throw new Error('secure text messages are covered by the PostgreSQL integration suite') },
    getMessages: async () => [],
    sendMessage: (id, d) => conv.sendMessage(id, userId, d.type, undefined, d.mediaId),
    getMyEnvelopes: async (id) => (await e2ee.getMyEnvelopes(id, userId)).envelopes as any,
    openMedia: (id) => e2ee.open(id, userId, '127.0.0.1') as any,
    downloadObject: async (id, s, d) => { await downloadAndDecrypt({ ...d, baseUrl: 'http://svc', fetch: (o.wrapFetch ?? ((f) => f))(serviceFetch(() => e2ee.openCiphertext(id, userId, s))), retry: { attempts: 3, baseDelayMs: 5 }, objectId: id, objectPath: `/media/${id}/ciphertext` }) },
    downloadLinkObject: async (token, dl, d) => { await downloadAndDecrypt({ ...d, baseUrl: 'http://svc', fetch: serviceFetch(() => media.openLinkCiphertext(token, dl)), retry: { attempts: 3, baseDelayMs: 5 }, objectId: token, objectPath: `/link/${token}` }) },
  })

  return { prisma, keys, e2ee, media, conv, alice, bob, carol, eve, direct, group, outsider, apiFor, xfer, close: xfer.close }
}

export const POLICY = {
  securityPreset: 'MAXIMUM', maxViews: 1 as number | null, maxViewingDurationSecs: 120 as number | null,
  downloadDisabled: true, forwardDisabled: true, watermarkRequired: true, screenshotWarning: true, auditAccess: true,
  expirationMode: 'AFTER_SEND', expirationDate: new Date(Date.now() + 4 * 3600_000).toISOString(),
}

export const dump = (prisma: any) => JSON.stringify(prisma.__tables, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))

/** Registers a format-2 key bundle for a user and returns everything a test needs to act as that user. */
export async function enrollBundle(w: { keys: any }, userId: string) {
  const b = await C.generateIdentityBundle()
  const key = await w.keys.register(userId, { publicKey: b.ecdhPublicKey, signingPublicKey: b.signingPublicKey })
  const priv = await C.importPrivateKeysNonExtractable(b.ecdhPrivateKeyJwk, b.signingPrivateKeyJwk)
  return { bundle: b, key, ecdh: priv.ecdh, signing: priv.signing }
}
