import { useState, useEffect, useRef, useCallback } from 'react'
import {
  Search, Plus, LogOut, Shield, Send, Paperclip, Lock,
  Users, Building2, MessageSquare, ChevronRight,
  MoreVertical, ShieldCheck
} from 'lucide-react'
import { useAuth } from '../AuthContext'
import { conversationsApi, mediaApi, e2eeClient } from '../api'
import { describeError } from '../e2ee/errors'
import { useRealtime } from '../useRealtime'
import AccountSecurityModal from '../components/AccountSecurityModal'
import OrganizationsModal from '../components/OrganizationsModal'
import NewConversationModal from '../components/NewConversationModal'
import SecureSendModal from '../components/SecureSendModal'
import SecureMediaCard from '../components/SecureMediaCard'
import KeySetupBanner from '../components/KeySetupBanner'
import VerifyContactModal from '../components/VerifyContactModal'

interface Participant {
  id: string
  name: string
  username: string
  avatarUrl?: string
  isOnline?: boolean
  lastSeenAt?: string
}

interface ConversationMember {
  id: string
  userId: string
  role: string
  user: Participant
}

interface Conversation {
  id: string
  type: string
  name?: string
  members: ConversationMember[]
  lastMessage?: {
    id: string
    content?: string
    type: string
    createdAt: string
    sender: { id: string; name: string }
  }
  updatedAt: string
}

interface MediaInfo {
  id: string
  filename: string
  mimeType: string
  fileSize: bigint | number
  encryptionAlgorithm: string
  policy?: {
    expirationDate?: string
    maxViews?: number
    maxViewingDurationSecs?: number
    watermarkRequired?: boolean
    downloadDisabled?: boolean
    securityPreset?: string
  }
  recipients?: Array<{ recipientId: string; isRevoked: boolean; viewCount: number }>
}

interface Message {
  id: string
  conversationId: string
  senderId: string
  type: string
  content?: string
  createdAt: string
  sender: { id: string; name: string; username: string; avatarUrl?: string }
  media?: MediaInfo
  replyToId?: string | null
  secure?: any
  replyTo?: { id: string; content?: string; sender: { id: string; name: string } }
}

function formatTime(dateStr: string) {
  const d = new Date(dateStr)
  const now = new Date()
  const diff = now.getTime() - d.getTime()
  if (diff < 60000) return 'just now'
  if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`
  if (diff < 86400000) return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' })
}

function getConvName(conv: Conversation, currentUserId: string) {
  if (conv.type === 'DIRECT') {
    const other = conv.members.find(m => m.userId !== currentUserId)
    return other?.user.name || 'Unknown'
  }
  return conv.name || 'Unnamed Group'
}

function getConvInitials(conv: Conversation, currentUserId: string) {
  const name = getConvName(conv, currentUserId)
  return name.split(' ').map(w => w[0]).slice(0, 2).join('').toUpperCase()
}

function getOtherUser(conv: Conversation, currentUserId: string): Participant | null {
  if (conv.type !== 'DIRECT') return null
  return conv.members.find(m => m.userId !== currentUserId)?.user || null
}

export default function MessengerPage() {
  const { user, logout } = useAuth()
  const [conversations, setConversations] = useState<Conversation[]>([])
  const [activeConvId, setActiveConvId] = useState<string | null>(null)
  const [verifyPeer, setVerifyPeer] = useState<{ id: string; name: string } | null>(null)
  const [messages, setMessages] = useState<Message[]>([])
  const [messageText, setMessageText] = useState('')
  const [searchQuery, setSearchQuery] = useState('')
  const [isLoadingConvs, setIsLoadingConvs] = useState(true)
  const [isLoadingMsgs, setIsLoadingMsgs] = useState(false)
  const [showNewConv, setShowNewConv] = useState(false)
  const [showSecureSend, setShowSecureSend] = useState(false)
  const [isMobileChat, setIsMobileChat] = useState(false)
  const messagesEndRef = useRef<HTMLDivElement>(null)
  /** Decrypted text per message id (cache). `error` entries mean this device could not verify/decrypt that message. */
  const [plain, setPlain] = useState<Record<string, { text?: string; status?: string; error?: string }>>({})
  const [sendError, setSendError] = useState<string | null>(null)
  const [showSecurity, setShowSecurity] = useState(false)
  const [showOrgs, setShowOrgs] = useState(false)
  const [chatSearch, setChatSearch] = useState('')
  const [searchHits, setSearchHits] = useState<string[] | null>(null)
  const lastIdRef = useRef<string | null>(null)

  const activeConv = conversations.find(c => c.id === activeConvId) || null

  const loadConversations = useCallback(async () => {
    try {
      const res = await conversationsApi.getAll()
      setConversations(res.data)
    } catch {
      /* silent */
    } finally {
      setIsLoadingConvs(false)
    }
  }, [])

  /** Verifies and decrypts messages locally; nothing is ever sent to the server. */
  const decryptAll = useCallback(async (list: Message[]) => {
    if (!user) return
    const out: Record<string, { text?: string; status?: string; error?: string }> = {}
    for (const m of list) {
      if (m.type !== 'SECURE_TEXT' || !m.secure) continue
      try { const d = await e2eeClient.decryptMessage(user.id, m as any); out[m.id] = { text: d.text, status: d.sender.status } }
      catch (e) { out[m.id] = { error: describeError(e) } }
    }
    setPlain(prev => ({ ...prev, ...out }))
  }, [user])

  const loadMessages = useCallback(async (convId: string) => {
    setIsLoadingMsgs(true)
    try {
      const res = await conversationsApi.getMessages(convId)
      setMessages(res.data)
      lastIdRef.current = res.data.length ? res.data[res.data.length - 1].id : null
      await decryptAll(res.data)
    } catch {
      setMessages([])
    } finally {
      setIsLoadingMsgs(false)
    }
  }, [decryptAll])

  /** Fetch only what is newer than the last message we have (used on every real-time event and after a reconnect). */
  const syncNew = useCallback(async (convId: string) => {
    const last = lastIdRef.current
    if (!last) return loadMessages(convId)
    try {
      const res = await conversationsApi.getMessages(convId, { after: last })
      if (!res.data.length) return
      setMessages(prev => { const seen = new Set(prev.map(m => m.id)); return [...prev, ...res.data.filter((m: Message) => !seen.has(m.id))] })
      lastIdRef.current = res.data[res.data.length - 1].id
      await decryptAll(res.data)
    } catch { loadMessages(convId) }
  }, [loadMessages, decryptAll])

  const rt = useRealtime(useCallback((ev) => {
    if (ev.t === 'message.new' || ev.t === 'message.deleted' || ev.t === 'conversation.updated') {
      loadConversations()
      if (activeConvId && ev.conversationId === activeConvId) { if (ev.t === 'message.deleted') loadMessages(activeConvId); else syncNew(activeConvId) }
    }
    if (ev.t === 'presence') loadConversations()
  }, [activeConvId, loadMessages, syncNew]), useCallback(() => {
    loadConversations(); if (activeConvId) syncNew(activeConvId) // after (re)connect: catch up on anything missed while offline
  }, [activeConvId, syncNew]))

  useEffect(() => {
    loadConversations()
  }, [loadConversations])

  useEffect(() => {
    setSearchHits(null); setChatSearch(''); setSendError(null)
    if (activeConvId) {
      loadMessages(activeConvId)
      rt.markRead(activeConvId)
    }
  }, [activeConvId, loadMessages, rt])

  // Safety net only: the WebSocket is the primary channel; this slow sync covers a silently dead connection.
  useEffect(() => {
    if (!activeConvId) return
    const t = setInterval(() => { if (!rt.connected) syncNew(activeConvId) }, 15000)
    return () => clearInterval(t)
  }, [activeConvId, rt, syncNew])

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [messages])

  const handleSelectConv = (convId: string) => {
    setActiveConvId(convId)
    setIsMobileChat(true)
  }

  const handleSendMessage = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!messageText.trim() || !activeConvId || !user) return
    const text = messageText.trim()
    setMessageText(''); setSendError(null)
    try {
      // Encrypted in this browser for every member, signed, then sent. The server never sees the text.
      const sent = await e2eeClient.sendSecureText({ userId: user.id, conversationId: activeConvId, text })
      setMessages(prev => prev.some(m => m.id === sent.id) ? prev : [...prev, sent as any])
      lastIdRef.current = sent.id
      setPlain(prev => ({ ...prev, [sent.id]: { text, status: 'SELF' } }))
      loadConversations()
    } catch (err) {
      setMessageText(text) // restore on failure
      setSendError(describeError(err))
    }
  }

  const runSearch = async () => {
    if (!activeConvId || !user || !chatSearch.trim()) { setSearchHits(null); return }
    try {
      // The server cannot search ciphertext: history is decrypted and matched here, on this device.
      const hits = await e2eeClient.searchMessages({ userId: user.id, conversationId: activeConvId, query: chatSearch })
      setSearchHits(hits.map(h => h.id))
    } catch (err) { setSendError(describeError(err)) }
  }

  const handleSecureMediaSent = (msg: Message) => {
    setMessages(prev => [...prev, msg])
    loadConversations()
    setShowSecureSend(false)
  }

  const filteredConvs = conversations.filter(conv => {
    if (!searchQuery.trim()) return true
    const name = getConvName(conv, user!.id).toLowerCase()
    return name.includes(searchQuery.toLowerCase())
  })

  return (
    <div className={`app-layout${isMobileChat ? ' chat-open' : ''}`}>
      {user && <KeySetupBanner userId={user.id} />}
      {/* ── Sidebar ───────────────────────────────── */}
      <aside className="sidebar">
        <div className="sidebar-header">
          <div className="sidebar-brand">
            <ShieldCheck size={20} className="brand-icon" />
            <h1>EncryptUs</h1>
          </div>
          <div className="sidebar-actions">
            <button
              className="icon-btn"
              title="New conversation"
              onClick={() => setShowNewConv(true)}
              id="new-conversation-btn"
            >
              <Plus size={18} />
            </button>
            <button
              className="icon-btn"
              onClick={() => setShowSecurity(true)}
              id="security-btn"
              aria-label="Account security"
              title="Account security (email verification, two-factor authentication)"
            >
              <Shield size={18} />
            </button>
            <button
              className="icon-btn"
              onClick={() => setShowOrgs(true)}
              id="orgs-btn"
              aria-label="Organizations"
              title="Organizations"
            >
              <Users size={18} />
            </button>
            <button
              className="icon-btn"
              onClick={logout}
              title="Sign out"
              aria-label="Sign out"
              id="logout-btn"
            >
              <LogOut size={18} />
            </button>
          </div>
        </div>

        <div className="sidebar-user">
          <div className="conversation-avatar small">
            {user?.name.charAt(0).toUpperCase()}
          </div>
          <div className="sidebar-user-info">
            <span className="sidebar-user-name">{user?.name}</span>
            <span className="sidebar-user-status">
              <span className="online-dot" />
              Online
            </span>
          </div>
        </div>

        <div className="sidebar-search">
          <div className="search-input-wrapper">
            <Search size={14} className="search-icon" />
            <input
              type="search"
              placeholder="Search conversations…"
              value={searchQuery}
              onChange={e => setSearchQuery(e.target.value)}
              id="search-conversations"
            />
          </div>
        </div>

        <div className="conversation-list">
          {isLoadingConvs ? (
            <div className="list-loading">
              {[1, 2, 3].map(i => (
                <div key={i} className="skeleton-conv" />
              ))}
            </div>
          ) : filteredConvs.length === 0 ? (
            <div className="list-empty">
              <MessageSquare size={32} />
              <p>{searchQuery ? 'No results' : 'No conversations yet'}</p>
            </div>
          ) : (
            filteredConvs.map(conv => {
              const other = getOtherUser(conv, user!.id)
              const isActive = conv.id === activeConvId
              const lastMsg = conv.lastMessage
              const convIcon = conv.type === 'GROUP' ? <Users size={20} /> : conv.type === 'ORGANIZATION' ? <Building2 size={20} /> : null

              return (
                <button
                  key={conv.id}
                  className={`conversation-item${isActive ? ' active' : ''}`}
                  onClick={() => handleSelectConv(conv.id)}
                  id={`conv-${conv.id}`}
                >
                  <div className={`conversation-avatar${conv.type !== 'DIRECT' ? ' group' : ''}`}>
                    {convIcon || getConvInitials(conv, user!.id)}
                    {other?.isOnline && <span className="online-indicator" />}
                  </div>
                  <div className="conversation-info">
                    <span className="conversation-name">{getConvName(conv, user!.id)}</span>
                    <span className="conversation-preview">
                      {lastMsg
                        ? lastMsg.type === 'SECURE_MEDIA'
                          ? '🔐 Secure media'
                          : lastMsg.type === 'FILE_REQUEST'
                          ? '📥 File request'
                          : lastMsg.type === 'SECURE_TEXT'
                          ? '🔒 Encrypted message'
                          : lastMsg.content
                        : 'No messages yet'}
                    </span>
                  </div>
                  <div className="conversation-meta">
                    {lastMsg && <span className="conversation-time">{formatTime(lastMsg.createdAt)}</span>}
                    {conv.type !== 'DIRECT' && (
                      <span className="conv-type-badge">
                        {conv.type === 'GROUP' ? 'Group' : 'Org'}
                      </span>
                    )}
                  </div>
                </button>
              )
            })
          )}
        </div>
      </aside>

      {/* ── Chat Area ─────────────────────────────── */}
      <main className="chat-area">
        {!activeConv ? (
          <div className="empty-state">
            <div className="empty-state-icon">
              <Lock size={40} />
            </div>
            <h2>Secure Messenger</h2>
            <p>Select a conversation to start messaging, or create a new one. Media is encrypted in your browser before upload. In this web version the server stores the wrapped file key, so it is not zero-knowledge.</p>
            <button className="btn btn-primary" onClick={() => setShowNewConv(true)}>
              <Plus size={16} /> New Conversation
            </button>
          </div>
        ) : (
          <>
            {/* Chat Header */}
            <div className="chat-header">
              <div className="chat-header-info">
                {isMobileChat && (
                  <button className="icon-btn" onClick={() => setIsMobileChat(false)}>
                    <ChevronRight size={20} style={{ transform: 'rotate(180deg)' }} />
                  </button>
                )}
                <div className={`conversation-avatar small${activeConv.type !== 'DIRECT' ? ' group' : ''}`}>
                  {activeConv.type === 'GROUP' ? <Users size={16} />
                    : activeConv.type === 'ORGANIZATION' ? <Building2 size={16} />
                    : getConvInitials(activeConv, user!.id)}
                </div>
                <div>
                  <div className="chat-header-name">{getConvName(activeConv, user!.id)}</div>
                  <div className="chat-header-status">
                    {activeConv.type === 'DIRECT'
                      ? getOtherUser(activeConv, user!.id)?.isOnline
                        ? '🟢 Online'
                        : '⚫ Offline'
                      : `${activeConv.members.length} members`}
                  </div>
                </div>
              </div>
              <form className="chat-search" role="search" onSubmit={(e) => { e.preventDefault(); runSearch() }}>
                <input
                  type="search" value={chatSearch} onChange={(e) => { setChatSearch(e.target.value); if (!e.target.value) setSearchHits(null) }}
                  placeholder="Search this chat (on this device)" aria-label="Search messages in this conversation" id="chat-search-input"
                />
              </form>
              <div className="chat-header-actions">
                <div className="security-badge" title="Files sent with Secure Send are end-to-end encrypted. Text messages are protected in transit and at rest on the server but are NOT end-to-end encrypted.">
                  <Shield size={12} />
                  Secure Send media: E2EE · Text: not E2EE
                </div>
                {activeConv.type === 'DIRECT' && (
                  <button className="icon-btn" title="Verify security number" aria-label="Verify security number" onClick={() => setVerifyPeer(getOtherUser(activeConv, user!.id))}>
                    <Shield size={18} />
                  </button>
                )}
                <button className="icon-btn" title="Conversation info">
                  <MoreVertical size={18} />
                </button>
              </div>
            </div>

            {/* Messages */}
            <div className="chat-messages" id="chat-messages">
              {isLoadingMsgs ? (
                <div className="messages-loading">
                  {[1, 2, 3].map(i => (
                    <div key={i} className={`skeleton-msg${i % 2 === 0 ? ' sent' : ''}`} />
                  ))}
                </div>
              ) : messages.length === 0 ? (
                <div className="messages-empty">
                  <Lock size={24} />
                  <p>No messages yet. Say hello!</p>
                </div>
              ) : (
                messages.filter(m => !searchHits || searchHits.includes(m.id)).map(msg => {
                  const isSent = msg.senderId === user!.id
                  const isSecurityEvent = msg.type === 'SECURITY_EVENT'

                  if (isSecurityEvent) {
                    return (
                      <div key={msg.id} className="security-event-msg">
                        <Shield size={14} />
                        <span>{msg.content}</span>
                        <span className="security-event-time">{formatTime(msg.createdAt)}</span>
                      </div>
                    )
                  }

                  if (msg.type === 'SECURE_MEDIA' && msg.media) {
                    return (
                      <div key={msg.id} className={`message-row${isSent ? ' sent' : ' received'}`}>
                        {!isSent && (
                          <div className="message-sender-name">{msg.sender.name}</div>
                        )}
                        <SecureMediaCard
                          media={msg.media}
                          messageId={msg.id}
                          isSent={isSent}
                          createdAt={msg.createdAt}
                          onRevoke={async () => {
                            try {
                              await mediaApi.revoke(msg.media!.id)
                              loadMessages(activeConvId!)
                            } catch {/* */}
                          }}
                        />
                        <div className="message-time-row">
                          <span className="message-time">{formatTime(msg.createdAt)}</span>
                        </div>
                      </div>
                    )
                  }

                  return (
                    <div key={msg.id} className={`message-row${isSent ? ' sent' : ' received'}`}>
                      {!isSent && (
                        <div className="message-sender-name">{msg.sender.name}</div>
                      )}
                      <div className={`message-bubble${isSent ? ' sent' : ' received'}`}>
                        {msg.replyTo && (
                          <div className="reply-preview">
                            <span className="reply-sender">{msg.replyTo.sender.name}</span>
                            <span className="reply-content">{plain[msg.replyTo.id]?.text ?? '↩ earlier message'}</span>
                          </div>
                        )}
                        {msg.type === 'SECURE_TEXT'
                          ? plain[msg.id]?.error
                            ? <span className="message-error" role="alert" title="This message could not be verified or decrypted on this device"><Lock size={12} /> {plain[msg.id].error}</span>
                            : plain[msg.id]?.text !== undefined
                              ? <span>{plain[msg.id].text}</span>
                              : <span className="message-pending"><Lock size={12} /> Decrypting…</span>
                          : <span>{msg.content}</span>}
                        <div className="message-time">
                          {formatTime(msg.createdAt)}
                          {msg.type === 'SECURE_TEXT' && plain[msg.id]?.status && plain[msg.id].status !== 'SELF' && (
                            <span className={`sender-status ${plain[msg.id].status === 'VERIFIED' ? 'verified' : 'unverified'}`} title={plain[msg.id].status === 'VERIFIED' ? 'Sender key verified out of band' : 'Signature valid, but the sender\'s key has not been verified out of band'}>
                              {plain[msg.id].status === 'VERIFIED' ? ' ✓ verified' : ' · unverified'}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  )
                })
              )}
              <div ref={messagesEndRef} />
            </div>

            {/* Input */}
            {sendError && <div className="send-error" role="alert" id="send-error">{sendError} <button type="button" className="link-btn" onClick={() => setSendError(null)}>Dismiss</button></div>}
            {searchHits && <div className="search-note" role="status">{searchHits.length} match{searchHits.length === 1 ? '' : 'es'} among messages this device can decrypt. <button type="button" className="link-btn" onClick={() => { setSearchHits(null); setChatSearch('') }}>Clear</button></div>}
            {!rt.connected && <div className="offline-note" role="status">Reconnecting… messages will sync automatically.</div>}
            <form className="chat-input-area" onSubmit={handleSendMessage}>
              <div className="chat-input-container">
                <div className="chat-input-actions">
                  <button type="button" className="chat-input-btn" title="Attach file">
                    <Paperclip size={18} />
                  </button>
                  <button
                    type="button"
                    className="chat-input-btn secure-send"
                    title="Secure Send — encrypted media"
                    id="secure-send-btn"
                    onClick={() => setShowSecureSend(true)}
                  >
                    <Lock size={18} />
                  </button>
                </div>
                <input
                  className="chat-input"
                  type="text"
                  placeholder="Type a message (text is not end-to-end encrypted)…"
                  value={messageText}
                  onChange={e => setMessageText(e.target.value)}
                  id="message-input"
                />
                <button
                  type="submit"
                  className="send-btn"
                  disabled={!messageText.trim()}
                  id="send-message-btn"
                  title="Send"
                >
                  <Send size={16} />
                </button>
              </div>
            </form>
          </>
        )}
      </main>

      {/* ── Modals ────────────────────────────────── */}
      {showSecurity && <AccountSecurityModal onClose={() => setShowSecurity(false)} />}
      {showOrgs && (
        <OrganizationsModal
          onClose={() => setShowOrgs(false)}
          onConversationCreated={(id) => { loadConversations(); setActiveConvId(id); setIsMobileChat(true); setShowOrgs(false) }}
        />
      )}
      {showNewConv && (
        <NewConversationModal
          onClose={() => setShowNewConv(false)}
          onCreated={(conv) => {
            setConversations(prev => {
              const exists = prev.find(c => c.id === conv.id)
              if (exists) return prev
              return [conv, ...prev]
            })
            setActiveConvId(conv.id)
            setIsMobileChat(true)
            setShowNewConv(false)
          }}
        />
      )}

      {verifyPeer && user && (
        <VerifyContactModal selfId={user.id} peerId={verifyPeer.id} peerName={verifyPeer.name} onClose={() => setVerifyPeer(null)} />
      )}
      {showSecureSend && activeConvId && (
        <SecureSendModal
          conversationId={activeConvId}
          conversation={activeConv!}
          currentUserId={user!.id}
          onClose={() => setShowSecureSend(false)}
          onSent={handleSecureMediaSent}
        />
      )}
    </div>
  )
}
