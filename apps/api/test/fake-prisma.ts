/**
 * Minimal in-memory stand-in for PrismaService, covering exactly the calls used by the key/media/conversation services.
 * It enforces the unique constraints that matter (incl. the partial "one ACTIVE key per user" index) and supports
 * rollback on a failed $transaction. It is a TEST FAKE, not a database: run the Postgres-backed checks locally.
 */
import { randomUUID } from 'crypto'

const err = (code: string, msg: string) => Object.assign(new Error(msg), { code })

type Row = Record<string, any>

const UNIQUES: Record<string, string[][]> = {
  user: [['id'], ['email'], ['username']],
  userPublicKey: [['id'], ['userId', 'version'], ['userId', 'fingerprint']],
  keyBackup: [['userId']],
  mediaKeyEnvelope: [['id'], ['mediaId', 'recipientId', 'recipientKeyId']],
  media: [['id']],
  mediaRecipient: [['id'], ['mediaId', 'recipientId']],
  conversationMember: [['id'], ['conversationId', 'userId']],
  message: [['id'], ['mediaId']],
  invitation: [['id'], ['token']],
}
const DEFAULTS: Record<string, () => Row> = {
  user: () => ({ isActive: true, failedLogins: 0, lockedUntil: null, isOnline: false, avatarUrl: null, passwordChangedAt: null }),
  session: () => ({ createdAt: new Date(), lastSeenAt: new Date(), revokedAt: null, revokedReason: null }),
  userPublicKey: () => ({ status: 'ACTIVE', algorithm: 'ECDH-P256', createdAt: new Date(), rotatedAt: null, revokedAt: null, revokedReason: null }),
  mediaKeyEnvelope: () => ({ status: 'ACTIVE', createdAt: new Date(), revokedAt: null, envelopeVersion: 1 }),
  media: () => ({ encryptionVersion: 0, createdAt: new Date(), nonce: null, ciphertextSize: null, chunkSize: null }),
  mediaRecipient: () => ({ viewCount: 0, isRevoked: false, firstAccessAt: null, grantedAt: new Date() }),
  viewingSession: () => ({ startedAt: new Date(), endedAt: null }),
  conversationMember: () => ({ role: 'MEMBER', joinedAt: new Date() }),
  message: () => ({ createdAt: new Date(), isDeleted: false, mediaId: null, content: null }),
  invitation: () => ({ status: 'PENDING', createdAt: new Date(), recipientId: null }),
  auditLog: () => ({ timestamp: new Date() }),
  accessPolicy: () => ({}),
  conversation: () => ({ isArchived: false, createdAt: new Date(), updatedAt: new Date(), name: null }),
}

export function createFakePrisma() {
  const t: Record<string, Row[]> = {}
  const table = (n: string) => (t[n] ||= [])

  const find = (name: string, id: any) => table(name).find((r) => r.id === id) ?? null

  const relations: Record<string, Record<string, (r: Row) => any>> = {
    media: {
      policies: (m) => table('accessPolicy').filter((p) => p.mediaId === m.id),
      owner: (m) => find('user', m.ownerId),
      message: (m) => table('message').find((x) => x.mediaId === m.id) ?? null,
      mediaKeys: () => [],
    },
    viewingSession: { mediaRecipient: (s) => find('mediaRecipient', s.mediaRecipientId) },
    mediaKeyEnvelope: { recipientKey: (e) => find('userPublicKey', e.recipientKeyId) },
    conversationMember: { user: (m) => find('user', m.userId) },
    invitation: { sender: (i) => find('user', i.senderId) },
    message: { sender: (m) => find('user', m.senderId), media: (m) => (m.mediaId ? find('media', m.mediaId) : null), replyTo: (m) => (m.replyToId ? find('message', m.replyToId) : null) },
  }

  const matches = (name: string, row: Row, where: any = {}): boolean => {
    for (const [k, v] of Object.entries(where)) {
      if (k === 'AND') { if (!(v as any[]).every((w) => matches(name, row, w))) return false; continue }
      if (k === 'OR') { if (!(v as any[]).some((w) => matches(name, row, w))) return false; continue }
      if (k === 'members' && name === 'conversation') {
        const some = (v as any).some
        if (!table('conversationMember').some((m) => m.conversationId === row.id && matches('conversationMember', m, some))) return false
        continue
      }
      if (relations[name]?.[k]) {
        const rel = relations[name][k](row)
        if (!rel || !matches(k, rel, v)) return false
        continue
      }
      const val = row[k]
      if (v && typeof v === 'object' && !(v instanceof Date)) {
        const o = v as any
        if ('not' in o && val === o.not) return false
        if ('in' in o && !o.in.includes(val)) return false
        if ('lt' in o && !(val < o.lt)) return false
        if ('gt' in o && !(val > o.gt)) return false
      } else if (val !== v) return false
    }
    return true
  }

  const flattenUnique = (where: any) => {
    const out: any = {}
    for (const [k, v] of Object.entries(where)) {
      if (k.includes('_') && v && typeof v === 'object') Object.assign(out, v)
      else out[k] = v
    }
    return out
  }

  const project = (name: string, row: Row | null, args: any) => {
    if (!row) return null
    let out: Row = { ...row }
    const inc = args?.include || {}
    for (const [rel, opt] of Object.entries(inc)) {
      if (rel === 'recipients') { out.recipients = table('mediaRecipient').filter((r) => r.mediaId === row.id && matches('mediaRecipient', r, (opt as any)?.where)); continue }
      if (rel === 'members') { out.members = table('conversationMember').filter((m) => m.conversationId === row.id).map((m) => project('conversationMember', m, opt as any)); continue }
      if (rel === 'messages' && name === 'conversation') {
        let ms = table('message').filter((m) => m.conversationId === row.id)
        const o: any = opt
        if (o?.orderBy) { const [[k, d]] = Object.entries(o.orderBy) as any; ms = [...ms].sort((x, y) => (x[k] > y[k] ? 1 : x[k] < y[k] ? -1 : 0) * (d === 'desc' ? -1 : 1)) }
        if (o?.take) ms = ms.slice(0, o.take)
        out.messages = ms.map((m) => project('message', m, o)); continue
      }
      const fn = relations[name]?.[rel]
      if (fn) {
        const v = fn(row)
        out[rel] = Array.isArray(v) ? v.map((x) => ((opt as any)?.select ? pick(x, (opt as any).select) : x)) : v && (opt as any)?.select ? pick(v, (opt as any).select) : v
      }
    }
    if (args?.select) {
      const sel = args.select, picked: Row = {}
      for (const k of Object.keys(sel).filter((k) => sel[k])) {
        const fn = relations[name]?.[k]
        picked[k] = fn && typeof sel[k] === 'object' && sel[k].select ? project(k, fn(row) as Row, { select: sel[k].select }) : (row[k] !== undefined ? row[k] : fn ? fn(row) : undefined)
      }
      out = picked
    }
    return out
  }
  const pick = (r: Row, sel: any) => Object.fromEntries(Object.keys(sel).filter((k) => sel[k]).map((k) => [k, r[k]]))

  const checkUnique = (name: string, row: Row, ignore?: Row) => {
    for (const cols of UNIQUES[name] ?? []) {
      if (cols.some((c) => row[c] === null || row[c] === undefined)) continue
      if (table(name).some((o) => o !== ignore && cols.every((c) => o[c] === row[c]))) throw err('P2002', `Unique constraint failed on ${name}(${cols.join(',')})`)
    }
    if (name === 'userPublicKey' && row.status === 'ACTIVE' && table(name).some((o) => o !== ignore && o.userId === row.userId && o.status === 'ACTIVE')) {
      throw err('P2002', 'Unique constraint failed on UserPublicKey_one_active_per_user')
    }
  }

  const model = (name: string) => ({
    findUnique: async (a: any) => project(name, table(name).find((r) => matches(name, r, flattenUnique(a.where))) ?? null, a),
    findFirst: async (a: any = {}) => {
      let rows = table(name).filter((r) => matches(name, r, flattenUnique(a.where || {})))
      if (a.orderBy) { const [[k, d]] = Object.entries(a.orderBy) as any; rows = [...rows].sort((x, y) => (x[k] > y[k] ? 1 : -1) * (d === 'desc' ? -1 : 1)) }
      return project(name, rows[0] ?? null, a)
    },
    findMany: async (a: any = {}) => {
      let rows = table(name).filter((r) => matches(name, r, flattenUnique(a.where || {})))
      if (a.orderBy) { const [[k, d]] = Object.entries(a.orderBy) as any; rows = [...rows].sort((x, y) => (x[k] > y[k] ? 1 : x[k] < y[k] ? -1 : 0) * (d === 'desc' ? -1 : 1)) }
      if (a.take) rows = rows.slice(0, a.take)
      return rows.map((r) => project(name, r, a))
    },
    count: async (a: any = {}) => table(name).filter((r) => matches(name, r, a.where || {})).length,
    create: async (a: any) => {
      const row = { id: randomUUID(), ...(DEFAULTS[name]?.() ?? {}), ...a.data }
      checkUnique(name, row)
      table(name).push(row)
      return project(name, row, a)
    },
    createMany: async (a: any) => { for (const d of a.data) await (model(name) as any).create({ data: d }); return { count: a.data.length } },
    update: async (a: any) => {
      const row = table(name).find((r) => matches(name, r, flattenUnique(a.where)))
      if (!row) throw err('P2025', 'Record not found')
      const next = { ...row }
      for (const [k, v] of Object.entries(a.data)) next[k] = v && typeof v === 'object' && 'increment' in (v as any) ? (row[k] ?? 0) + (v as any).increment : v
      checkUnique(name, next, row)
      Object.assign(row, next)
      return project(name, row, a)
    },
    updateMany: async (a: any) => {
      const rows = table(name).filter((r) => matches(name, r, flattenUnique(a.where || {})))
      for (const row of rows) for (const [k, v] of Object.entries(a.data)) row[k] = v && typeof v === 'object' && 'increment' in (v as any) ? (row[k] ?? 0) + (v as any).increment : v
      return { count: rows.length }
    },
    upsert: async (a: any) => {
      const row = table(name).find((r) => matches(name, r, flattenUnique(a.where)))
      return row ? (model(name) as any).update({ where: a.where, data: a.update }) : (model(name) as any).create({ data: a.create })
    },
    delete: async (a: any) => { const i = table(name).findIndex((r) => matches(name, r, flattenUnique(a.where))); if (i < 0) throw err('P2025', 'nf'); return table(name).splice(i, 1)[0] },
  })

  const names = ['notification', 'keyBackup', 'session', 'user', 'userPublicKey', 'mediaKeyEnvelope', 'media', 'accessPolicy', 'mediaRecipient', 'viewingSession', 'device', 'conversation', 'conversationMember', 'message', 'auditLog', 'invitation', 'revocation']
  const db: any = {}
  for (const n of names) db[n] = model(n)
  db.$connect = async () => {}
  db.$transaction = async (fn: any) => {
    const snap = JSON.stringify(t, (_k, v) => (typeof v === 'bigint' ? { __big: v.toString() } : v))
    const backup = Object.fromEntries(Object.entries(t).map(([k, rows]) => [k, rows.map((r) => ({ ...r }))]))
    try { return await fn(db) } catch (e) {
      for (const k of Object.keys(t)) delete t[k]
      Object.assign(t, backup)
      void snap
      throw e
    }
  }
  db.__tables = t
  return db
}
