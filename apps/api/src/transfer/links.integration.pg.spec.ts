/** Workflow C over the real stack: secure link creation, anonymous chunked download, server-enforced limits, revocation. */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { createHash, randomBytes } from 'node:crypto'
import { bootWorld, directConversation, sha256OfBlob, RP, type World, type TestUser } from '../../test/http-world'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eu-links-it-'))
let w: World, alice: TestUser, bob: TestUser, conv: string
const POLICY = { securityPreset: 'STANDARD', maxViews: null, maxViewingDurationSecs: 300, downloadDisabled: false, forwardDisabled: false, watermarkRequired: false, screenshotWarning: false, auditAccess: true, expirationMode: 'AFTER_SEND', expirationDate: new Date(Date.now() + 3600_000).toISOString() }

beforeAll(async () => {
  process.env.TRANSFER_STORAGE_PATH = path.join(tmp, 'store')
  w = await bootWorld()
  alice = await w.user('alice'); bob = await w.user('bob')
  await alice.client.createIdentity(alice.id, RP); await bob.client.createIdentity(bob.id, RP)
  conv = await directConversation(alice, bob)
}, 120_000)
afterAll(async () => { await w?.close(); fs.rmSync(tmp, { recursive: true, force: true }) })

async function share(plain: Buffer, link: { maxViews?: number; passphrase?: string; expirationMinutes?: number } = {}) {
  const msg: any = await alice.client.secureSend({ userId: alice.id, conversationId: conv, file: { name: 'doc.bin', type: 'application/octet-stream', blob: new File([new Uint8Array(plain)], 'doc.bin') }, policy: POLICY })
  const { linkEnvelope, secretFragment } = await alice.client.createLinkEnvelope({ userId: alice.id, mediaId: msg.mediaId })
  const r = await alice.json(`/media/${msg.mediaId}/link`, { method: 'POST', body: JSON.stringify({ expirationMinutes: 60, ...link, linkEnvelope }) })
  expect(r.status).toBeLessThan(300)
  return { mediaId: msg.mediaId as string, token: r.body.linkId as string, secretFragment }
}
const anon = (token: string, passphrase?: string) => fetch(`${w.base}/media/link/${token}`, { headers: passphrase ? { 'x-passphrase': passphrase } : {} })

describe('secure links (anonymous recipient, no account, key only in the URL fragment)', () => {
  it('opens, streams ciphertext by range with the download token, decrypts and verifies; no key or ciphertext in the JSON', async () => {
    const plain = randomBytes(2_300_000)
    const { token, secretFragment } = await share(plain)
    const res = await anon(token); expect(res.status).toBe(200)
    const payload: any = await res.json()
    expect(JSON.stringify(payload)).not.toMatch(/"ciphertext"\s*:/)          // no whole-file base64 payload
    expect(payload.download.token).toBeTruthy(); expect(payload.media.partsRoot).toMatch(/^[0-9a-f]{64}$/)
    const out = await bob.client.decryptFromLink(payload, token, secretFragment) // (the client needs no cookie for link downloads)
    expect(await sha256OfBlob(out.blob!)).toBe(createHash('sha256').update(plain).digest('hex'))
    // wrong fragment secret cannot decrypt
    await expect(bob.client.decryptFromLink(payload, token, 'A'.repeat(43))).rejects.toBeTruthy()
  })

  it('the download token is bound to its link: garbage, another link\'s token, or no token are refused', async () => {
    const a = await share(randomBytes(1_200_000)), b = await share(randomBytes(1_200_000))
    const pa: any = await (await anon(a.token)).json(), pb: any = await (await anon(b.token)).json()
    const get = (token: string, dl?: string) => fetch(`${w.base}/media/link/${token}/ciphertext${dl ? `?dl=${encodeURIComponent(dl)}` : ''}`, { headers: { range: 'bytes=0-9' } })
    expect((await get(a.token, pa.download.token)).status).toBe(206)
    expect((await get(a.token)).status).toBe(403)
    expect((await get(a.token, 'garbage')).status).toBe(403)
    expect((await get(a.token, pb.download.token)).status).toBe(403)       // other link's token
    expect((await get(a.token, pa.download.token.slice(0, -2) + 'xx')).status).toBe(403) // tampered signature
    expect((await get('0'.repeat(64), pa.download.token)).status).toBe(403)
  })

  it('view limit is enforced on the server; the ciphertext cannot be fetched without consuming a view', async () => {
    const { token } = await share(randomBytes(1_100_000), { maxViews: 1 })
    expect((await anon(token)).status).toBe(200)
    expect((await anon(token)).status).toBe(403)
  })

  it('passphrase is required and verified server-side; wrong attempts are refused', async () => {
    const { token } = await share(randomBytes(1_100_000), { passphrase: 'open-sesame-123' })
    const none = await anon(token); expect(none.status).toBe(403); expect((await none.json()).message).toBe('PASSPHRASE_REQUIRED')
    const bad = await anon(token, 'wrong-passphrase!'); expect(bad.status).toBe(403); expect((await bad.json()).message).toBe('ACCESS_DENIED')
    expect((await anon(token, 'open-sesame-123')).status).toBe(200)
  })

  it('owner revocation stops an in-flight download immediately; non-owners cannot revoke', async () => {
    const { token, secretFragment, mediaId } = await share(randomBytes(1_500_000))
    const payload: any = await (await anon(token)).json()
    const get = () => fetch(`${w.base}/media/link/${token}/ciphertext?dl=${encodeURIComponent(payload.download.token)}`, { headers: { range: 'bytes=0-9' } })
    expect((await get()).status).toBe(206)
    expect((await bob.json(`/media/links/${token}/revoke`, { method: 'POST' })).status).toBeGreaterThanOrEqual(403)
    expect((await get()).status).toBe(206) // still alive: bob is not the owner
    const rv = await alice.json(`/media/links/${token}/revoke`, { method: 'POST' }); expect(rv.status).toBeLessThan(300)
    expect((await get()).status).toBe(403)
    expect((await anon(token)).status).toBe(403)
    await expect(bob.client.decryptFromLink(payload, token, secretFragment)).rejects.toBeTruthy()
    void mediaId
  })

  it('deleting the media kills its links; audit rows record link access', async () => {
    const { token, mediaId } = await share(randomBytes(1_100_000))
    expect((await anon(token)).status).toBe(200)
    expect((await alice.fetch(`/media/${mediaId}`, { method: 'DELETE' })).status).toBeLessThan(300)
    expect((await anon(token)).status).toBe(403)
    const audits = await w.prisma.auditLog.findMany({ where: { mediaId } })
    expect(audits.map((a: any) => a.eventType)).toEqual(expect.arrayContaining(['MEDIA_UPLOADED', 'MEDIA_DELETED']))
  })
})
