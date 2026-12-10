import { useEffect, useMemo, useRef, useState } from 'react'

export type RtEvent =
  | { t: 'message.new'; conversationId: string; messageId: string; senderId: string; createdAt: string }
  | { t: 'message.deleted'; conversationId: string; messageId: string }
  | { t: 'read'; conversationId: string; userId: string; at: string }
  | { t: 'conversation.updated'; conversationId: string }
  | { t: 'presence'; userId: string; online: boolean }

/**
 * Real-time channel to /api/ws. Authentication is the httpOnly session cookie (never a token in JS). Events are metadata only;
 * the page fetches and decrypts content over REST. Reconnects with exponential backoff + jitter and calls `onConnected` after EVERY
 * (re)connect so the page can synchronise whatever it missed while offline.
 */
export function useRealtime(onEvent: (e: RtEvent) => void, onConnected: () => void) {
  const [connected, setConnected] = useState(false)
  const wsRef = useRef<WebSocket | null>(null)
  const handlers = useRef({ onEvent, onConnected })
  handlers.current = { onEvent, onConnected }

  useEffect(() => {
    let stopped = false, attempt = 0, timer: ReturnType<typeof setTimeout> | undefined, ping: ReturnType<typeof setInterval> | undefined
    const open = () => {
      if (stopped) return
      const ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/api/ws`)
      wsRef.current = ws
      ws.onmessage = (m) => {
        let ev: any; try { ev = JSON.parse(m.data) } catch { return }
        if (ev.t === 'hello') { attempt = 0; setConnected(true); handlers.current.onConnected(); return }
        if (ev.t === 'pong') return
        handlers.current.onEvent(ev)
      }
      ws.onclose = (c) => {
        setConnected(false); clearInterval(ping)
        if (stopped || c.code === 4401) return // session ended: the auth layer will send the user to login
        timer = setTimeout(open, Math.min(30_000, 500 * 2 ** attempt++) * (0.7 + Math.random() * 0.6))
      }
      ws.onerror = () => ws.close()
      ping = setInterval(() => { if (ws.readyState === WebSocket.OPEN) ws.send('{"t":"ping"}') }, 20_000)
    }
    open()
    return () => { stopped = true; clearTimeout(timer); clearInterval(ping); wsRef.current?.close() }
  }, [])

  return useMemo(() => ({
    get connected() { return connected },
    markRead: (conversationId: string) => { const ws = wsRef.current; if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ t: 'read', conversationId })) },
  }), [connected])
}
