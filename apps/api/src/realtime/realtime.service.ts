import { Injectable, Logger, OnApplicationBootstrap, OnModuleDestroy } from '@nestjs/common'
import { HttpAdapterHost } from '@nestjs/core'
import { JwtService } from '@nestjs/jwt'
import { randomUUID } from 'crypto'
import { WebSocketServer, WebSocket } from 'ws'
import type { IncomingMessage } from 'http'
import type { Duplex } from 'stream'
import { PrismaService } from '../prisma.service.js'
import { AuthService } from '../auth/auth.service.js'
import { authConfig, parseCookies, sessionCookieName } from '../auth/auth.config.js'
import { UUID_RE } from '../common/validation.js'

export const WS_PATH = '/api/ws'
const CHANNEL = 'eu:rt:events', PRESENCE_TTL_S = 90

interface Client { ws: WebSocket; id: string; userId: string; sessionId: string; alive: boolean; budget: number; presence: Promise<void> }
export type RtEvent =
  | { t: 'message.new'; conversationId: string; messageId: string; senderId: string; createdAt: string }
  | { t: 'message.deleted'; conversationId: string; messageId: string }
  | { t: 'read'; conversationId: string; userId: string; at: string }
  | { t: 'conversation.updated'; conversationId: string }
  | { t: 'presence'; userId: string; online: boolean }

/**
 * Real-time channel (WebSocket, path /api/ws).
 *  - Handshake: Origin must be in the CORS allow-list (cross-site WebSocket hijacking), the httpOnly session cookie must carry a live
 *    session (same check as REST), the account must be active.
 *  - Events carry METADATA ONLY (ids, timestamps); message content is fetched over REST and decrypted client-side.
 *  - Authorization is evaluated at DELIVERY time from the database (current conversation membership): leaving a conversation or an
 *    organization stops events immediately. There is no client-driven subscription, so nothing can be subscribed by guessing ids.
 *  - Sessions are re-validated every 30 s; revoked/expired sessions are closed with code 4401.
 *  - With REDIS_URL, events fan out across API instances through Redis pub/sub and presence is kept in Redis; without it, in-process.
 */
@Injectable()
export class RealtimeService implements OnApplicationBootstrap, OnModuleDestroy {
  private log = new Logger('Realtime')
  private wss?: WebSocketServer
  private clients = new Map<string, Set<Client>>()
  private timers: NodeJS.Timeout[] = []
  private pub: any; private sub: any
  private localPresence = new Map<string, Set<string>>()
  private upgradeHandler?: (req: IncomingMessage, socket: Duplex, head: Buffer) => void
  private server: any

  constructor(private prisma: PrismaService, private jwt: JwtService, private auth: AuthService, private host: HttpAdapterHost) {}

  async onApplicationBootstrap() {
    this.server = this.host.httpAdapter.getHttpServer()
    this.wss = new WebSocketServer({ noServer: true, maxPayload: 4096 })
    this.upgradeHandler = (req, socket, head) => {
      if (new URL(req.url || '/', 'http://x').pathname !== WS_PATH) return // not ours
      this.handshake(req, socket, head).catch(() => this.reject(socket, 500))
    }
    this.server.on('upgrade', this.upgradeHandler)

    if (process.env.REDIS_URL && process.env.NODE_ENV !== 'unit') {
      const mod: any = await import('ioredis'); const Redis = mod.default?.default ?? mod.default ?? mod.Redis
      this.pub = new Redis(process.env.REDIS_URL, { maxRetriesPerRequest: 2, lazyConnect: false }); this.sub = new Redis(process.env.REDIS_URL)
      this.pub.on('error', () => undefined); this.sub.on('error', () => undefined)
      await this.sub.subscribe(CHANNEL)
      this.sub.on('message', (_c: string, raw: string) => { try { const m = JSON.parse(raw); this.deliver(m.c, m.p).catch(() => undefined) } catch { /* ignore malformed */ } })
    }
    this.timers.push(setInterval(() => this.heartbeat().catch(() => undefined), 25_000).unref())
    this.timers.push(setInterval(() => this.revalidate().catch(() => undefined), 30_000).unref())
  }

  async onModuleDestroy() {
    this.timers.forEach(clearInterval)
    if (this.upgradeHandler) this.server?.off('upgrade', this.upgradeHandler)
    for (const set of this.clients.values()) for (const c of set) c.ws.terminate()
    this.wss?.close()
    await Promise.allSettled([this.pub?.quit(), this.sub?.quit()])
  }

  private reject(socket: Duplex, status: number) {
    const text = status === 401 ? 'Unauthorized' : status === 403 ? 'Forbidden' : 'Error'
    try { socket.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`) } catch { /* closed */ }
    socket.destroy()
  }

  private async handshake(req: IncomingMessage, socket: Duplex, head: Buffer) {
    const origin = req.headers.origin
    if (!origin || !authConfig().origins.includes(origin)) return this.reject(socket, 403)
    const token = parseCookies(req.headers.cookie)[sessionCookieName()]
    if (!token) return this.reject(socket, 401)
    let payload: any
    try { payload = this.jwt.verify(token) } catch { return this.reject(socket, 401) }
    const session = await this.auth.validateSession(payload?.sid, payload?.sub)
    const user = session ? await this.prisma.user.findUnique({ where: { id: payload.sub }, select: { id: true, isActive: true } }) : null
    if (!session || !user?.isActive) return this.reject(socket, 401)
    this.wss!.handleUpgrade(req, socket as any, head, (ws) => this.onConnection(ws, user.id, session.id))
  }

  private async onConnection(ws: WebSocket, userId: string, sessionId: string) {
    const c: Client = { ws, id: randomUUID(), userId, sessionId, alive: true, budget: 30, presence: Promise.resolve() }
    if (!this.clients.has(userId)) this.clients.set(userId, new Set())
    this.clients.get(userId)!.add(c)
    ws.on('pong', () => { c.alive = true })
    ws.on('message', (data) => this.onFrame(c, data.toString()).catch(() => undefined))
    ws.on('close', () => { this.clients.get(userId)?.delete(c); if (!this.clients.get(userId)?.size) this.clients.delete(userId); // serialized after this socket's own 'online' registration, so an immediate close can never leak a ghost entry
      c.presence = c.presence.then(() => this.setPresence(userId, c.id, false)).catch(() => undefined) })
    ws.on('error', () => ws.terminate())
    c.presence = this.setPresence(userId, c.id, true).catch(() => undefined)
    await c.presence // registered BEFORE the client is told it is connected
    this.send(c, { t: 'hello', userId, serverTime: new Date().toISOString() })
  }

  private send(c: Client, obj: unknown) { if (c.ws.readyState === WebSocket.OPEN) c.ws.send(JSON.stringify(obj)) }

  private async onFrame(c: Client, raw: string) {
    if (--c.budget < 0) return c.ws.close(4429, 'rate limit') // refilled every 10 s below
    let m: any; try { m = JSON.parse(raw) } catch { return c.ws.close(4400, 'bad frame') }
    if (m?.t === 'ping') return this.send(c, { t: 'pong' })
    if (m?.t === 'read' && typeof m.conversationId === 'string' && UUID_RE.test(m.conversationId)) {
      const at = new Date()
      const r = await this.prisma.conversationMember.updateMany({ where: { conversationId: m.conversationId, userId: c.userId }, data: { lastReadAt: at } })
      if (r.count === 1) await this.publish(m.conversationId, { t: 'read', conversationId: m.conversationId, userId: c.userId, at: at.toISOString() })
      return
    }
    c.ws.close(4400, 'unknown frame')
  }

  /** Publishes an event to the CURRENT members of a conversation (on every API instance). */
  async publish(conversationId: string, ev: RtEvent) {
    if (this.pub) { try { await this.pub.publish(CHANNEL, JSON.stringify({ c: conversationId, p: ev })); return } catch { /* fall back to local delivery */ } }
    await this.deliver(conversationId, ev)
  }

  private async deliver(conversationId: string, ev: RtEvent) {
    if (!this.clients.size) return
    const members = await this.prisma.conversationMember.findMany({ where: { conversationId }, select: { userId: true } })
    const frame = JSON.stringify({ ...ev, ...(ev.t === 'presence' ? {} : {}) })
    for (const m of members) for (const c of this.clients.get(m.userId) ?? []) if (c.ws.readyState === WebSocket.OPEN) c.ws.send(frame)
  }

  /** Presence is shared only with people you share a conversation with. */
  private async publishPresence(userId: string, online: boolean) {
    await this.prisma.user.update({ where: { id: userId }, data: { isOnline: online, lastSeenAt: new Date() } }).catch(() => undefined)
    const convs = await this.prisma.conversationMember.findMany({ where: { userId }, select: { conversationId: true }, take: 500 })
    for (const c of convs) await this.publish(c.conversationId, { t: 'presence', userId, online })
  }
  private async setPresence(userId: string, socketId: string, on: boolean) {
    let nowOnline: boolean | null = null
    if (this.pub) {
      const key = `eu:p:${userId}`
      try {
        if (on) { await this.pub.sadd(key, socketId); await this.pub.expire(key, PRESENCE_TTL_S); nowOnline = (await this.pub.scard(key)) === 1 ? true : null }
        else { await this.pub.srem(key, socketId); nowOnline = (await this.pub.scard(key)) === 0 ? false : null }
      } catch { /* redis unavailable: no transition published */ }
    } else {
      const s = this.localPresence.get(userId) ?? new Set<string>(); this.localPresence.set(userId, s)
      if (on) { s.add(socketId); if (s.size === 1) nowOnline = true } else { s.delete(socketId); if (s.size === 0) { this.localPresence.delete(userId); nowOnline = false } }
    }
    if (nowOnline !== null) await this.publishPresence(userId, nowOnline)
  }

  private async heartbeat() {
    for (const set of this.clients.values()) for (const c of set) {
      c.budget = 30
      if (!c.alive) { c.ws.terminate(); continue }
      c.alive = false; try { c.ws.ping() } catch { /* closing */ }
      if (this.pub) this.pub.expire(`eu:p:${c.userId}`, PRESENCE_TTL_S).catch(() => undefined)
    }
  }
  private async revalidate() {
    for (const [userId, set] of this.clients) for (const c of set) {
      const s = await this.auth.validateSession(c.sessionId, userId)
      const u = s ? await this.prisma.user.findUnique({ where: { id: userId }, select: { isActive: true } }) : null
      if (!s || !u?.isActive) c.ws.close(4401, 'session ended')
    }
  }
  /** Test hook (also used on explicit logout paths): re-check every connected session now. */
  async revalidateNow() { await this.revalidate() }
  connectionCount() { let n = 0; for (const s of this.clients.values()) n += s.size; return n }
}
