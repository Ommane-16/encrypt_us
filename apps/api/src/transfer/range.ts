import { TransferError } from './transfer.service.js'

/** Parses a single `bytes=a-b | a- | -n` range. Returns null when no Range header is present. */
export function parseRange(h: string | undefined, size: number): { start: number; end: number } | null {
  if (h === undefined) return null
  const m = /^bytes=(\d*)-(\d*)$/.exec(h.trim())
  const bad = () => new TransferError(416, 'RANGE_NOT_SATISFIABLE')
  if (!m || (m[1] === '' && m[2] === '')) throw bad()
  let start: number, end: number
  if (m[1] === '') { const n = Number(m[2]); if (n === 0) throw bad(); start = Math.max(0, size - n); end = size - 1 }
  else { start = Number(m[1]); end = m[2] === '' ? size - 1 : Math.min(Number(m[2]), size - 1) }
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start >= size || start > end) throw bad()
  return { start, end }
}

/** Writes a (possibly ranged) streamed response. `res` is the raw express response. */
export async function sendObject(
  req: { headers: Record<string, any> }, res: any, o: { size: number; etag: string; open(start: number, end: number): NodeJS.ReadableStream },
) {
  const im = req.headers['if-match']
  const etag = `"${o.etag}"`
  if (im !== undefined && im !== etag && im !== '*') throw new TransferError(412, 'PRECONDITION_FAILED')
  const range = parseRange(req.headers['range'], o.size)
  const [s, e, status] = range ? [range.start, range.end, 206] : [0, o.size - 1, 200]
  res.status(status)
  res.set({
    'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
    'Accept-Ranges': 'bytes', ETag: etag, 'Content-Length': String(e - s + 1),
    ...(range ? { 'Content-Range': `bytes ${s}-${e}/${o.size}` } : {}),
  })
  await new Promise<void>((resolve) => {
    const stream = o.open(s, e) as any
    stream.on('error', () => { res.destroy(); resolve() })
    res.on('close', () => { stream.destroy?.(); resolve() })
    stream.pipe(res)
  })
}
