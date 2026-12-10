/**
 * Framework-free HTTP adapter (node:http signature) for the transfer protocol. NestJS controllers can delegate to the same
 * UploadService; this handler also lets the protocol be tested over real sockets.
 *
 *   POST   /uploads                  {plaintextSize}          -> 201 UploadStatus
 *   GET    /uploads/:id                                       -> 200 UploadStatus
 *   PUT    /uploads/:id/parts/:k     header x-part-sha256     -> 200 {duplicate}
 *   POST   /uploads/:id/complete     {partsRoot}              -> 200 ObjectMeta
 *   DELETE /uploads/:id                                       -> 204
 *   GET|HEAD /objects/:id            Range: bytes=a-b | a-    -> 200/206 (ETag = partsRoot, If-Match honoured)
 *   DELETE /objects/:id                                       -> 204
 * Authentication/authorisation are injected; rate limiting, CSRF/Origin checks and TLS belong to the surrounding app/proxy.
 */
import type { IncomingMessage, ServerResponse } from 'node:http'
import { pipeline } from 'node:stream/promises'
import { UploadService, TransferError, type ObjectMeta } from './server'

export interface TransferHandlerOptions {
  service: UploadService
  /** Return the authenticated user id, or null. */
  authenticate(req: IncomingMessage): Promise<string | null>
  /** May this user download this object? (recipient/ownership/policy checks live in the application.) */
  authorizeDownload(userId: string, objectId: string, meta: ObjectMeta): Promise<boolean>
  maxConcurrentParts?: number
}

const send = (res: ServerResponse, status: number, body?: unknown, headers: Record<string, string> = {}) => {
  const payload = body === undefined ? undefined : JSON.stringify(body)
  res.writeHead(status, { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...(payload ? { 'content-type': 'application/json' } : {}), ...headers })
  res.end(payload)
}

async function readJson(req: IncomingMessage, limit = 4096): Promise<any> {
  let size = 0; const chunks: Buffer[] = []
  for await (const c of req) { size += (c as Buffer).length; if (size > limit) throw new TransferError(413, 'BODY_TOO_LARGE'); chunks.push(c as Buffer) }
  try { const v = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); if (v === null || typeof v !== 'object' || Array.isArray(v)) throw 0; return v } catch { throw new TransferError(400, 'INVALID_JSON') }
}

function parseRange(h: string | undefined, size: number): { start: number; end: number } | 'invalid' | null {
  if (h === undefined) return null
  const m = /^bytes=(\d*)-(\d*)$/.exec(h.trim()); if (!m || (m[1] === '' && m[2] === '')) return 'invalid'
  let start: number, end: number
  if (m[1] === '') { const n = Number(m[2]); if (n === 0) return 'invalid'; start = Math.max(0, size - n); end = size - 1 }
  else { start = Number(m[1]); end = m[2] === '' ? size - 1 : Math.min(Number(m[2]), size - 1) }
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= size || start > end) return 'invalid'
  return { start, end }
}

export function createTransferHandler(o: TransferHandlerOptions) {
  const maxParts = o.maxConcurrentParts ?? 32; let activeParts = 0
  return async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const url = new URL(req.url ?? '/', 'http://x'); const p = url.pathname; const method = req.method ?? 'GET'
      const userId = await o.authenticate(req)
      if (!userId) return send(res, 401, { code: 'UNAUTHENTICATED' })
      let m: RegExpExecArray | null

      if (method === 'POST' && p === '/uploads') return send(res, 201, await o.service.create(userId, await readJson(req)))
      if ((m = /^\/uploads\/([^/]+)$/.exec(p))) {
        if (method === 'GET') return send(res, 200, await o.service.status(userId, m[1]))
        if (method === 'DELETE') { await o.service.abort(userId, m[1]); return send(res, 204) }
      }
      if (method === 'PUT' && (m = /^\/uploads\/([^/]+)\/parts\/(\d{1,10})$/.exec(p))) {
        const sha = req.headers['x-part-sha256']
        if (activeParts >= maxParts) return send(res, 503, { code: 'BUSY' }, { 'retry-after': '1' })
        activeParts++
        try { return send(res, 200, await o.service.putPart(userId, m[1], Number(m[2]), req, typeof sha === 'string' ? sha : '')) } finally { activeParts-- }
      }
      if (method === 'POST' && (m = /^\/uploads\/([^/]+)\/complete$/.exec(p))) return send(res, 200, await o.service.complete(userId, m[1], await readJson(req)))

      if ((m = /^\/objects\/([^/]+)$/.exec(p))) {
        const id = m[1]
        if (method === 'DELETE') { await o.service.deleteObject(userId, id); return send(res, 204) }
        if (method === 'GET' || method === 'HEAD') {
          const meta = await o.service.getObject(id)
          if (!meta || !(await o.authorizeDownload(userId, id, meta))) return send(res, 404, { code: 'NOT_FOUND' }) // same answer for missing and forbidden
          if ((await o.service.objectFileSize(id)) !== meta.ciphertextSize) return send(res, 500, { code: 'OBJECT_CORRUPT' }) // stored bytes no longer match metadata: refuse, never serve a short body
          const etag = `"${meta.partsRoot}"`
          const im = req.headers['if-match']; if (im !== undefined && im !== etag && im !== '*') return send(res, 412, { code: 'PRECONDITION_FAILED' })
          const size = meta.ciphertextSize, range = parseRange(req.headers['range'] as string | undefined, size)
          const base = { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'accept-ranges': 'bytes', etag, 'content-type': 'application/octet-stream' }
          if (range === 'invalid') { res.writeHead(416, { ...base, 'content-range': `bytes */${size}` }); return void res.end() }
          const [s, e, status] = range ? [range.start, range.end, 206] : [0, size - 1, 200]
          res.writeHead(status, { ...base, 'content-length': String(e - s + 1), ...(range ? { 'content-range': `bytes ${s}-${e}/${size}` } : {}) })
          if (method === 'HEAD') return void res.end()
          await pipeline(o.service.openObjectRange(id, s, e), res).catch(() => { /* client went away */ })
          return
        }
      }
      return send(res, 404, { code: 'NOT_FOUND' })
    } catch (e) {
      if (res.headersSent) { res.destroy(); return }
      if (e instanceof TransferError) return send(res, e.status, { code: e.code })
      return send(res, 500, { code: 'INTERNAL' }) // no internal detail in responses
    }
  }
}
