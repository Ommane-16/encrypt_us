import axios from 'axios'
import { E2eeClient } from './e2ee/client'
import type { E2eeApi } from './e2ee/client'
import { uploadBlob, downloadAndDecrypt } from '@encryptus/transfer'
import { IndexedDbLedgerStore } from '@encryptus/crypto'
import { indexedDbPendingStore } from './e2ee/pending'
import { indexedDbKeyStore } from './e2ee/keystore'
import { indexedDbTrustStore } from './e2ee/trust'

// Browser auth uses an httpOnly session cookie (set by the API; JavaScript cannot read it) plus a per-session CSRF token
// that lives ONLY in this module's memory (re-fetched from GET /auth/session after a reload). Nothing sensitive is
// persisted in localStorage/sessionStorage, and there is no Authorization-header fallback.
const api = axios.create({
  baseURL: '/api',
  withCredentials: true,
  headers: { 'Content-Type': 'application/json' },
})

let csrfToken: string | null = null
export const setCsrfToken = (t: string | null) => { csrfToken = t }

const UNSAFE = new Set(['post', 'put', 'patch', 'delete'])
api.interceptors.request.use((config) => {
  if (csrfToken && UNSAFE.has((config.method || 'get').toLowerCase())) config.headers['X-CSRF-Token'] = csrfToken
  return config
})

// Expired / revoked session: tell the app (AuthContext clears state; routes redirect). Auth endpoints handle their own errors.
const AUTH_PATHS = ['/auth/login', '/auth/register', '/auth/session']
api.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401 && !AUTH_PATHS.some((p) => String(err.config?.url).endsWith(p))) {
      setCsrfToken(null)
      window.dispatchEvent(new Event('encryptus:unauthenticated'))
    }
    return Promise.reject(err)
  }
)

export default api

// ── Auth API ────────────────────────────────────
export const authApi = {
  register: (data: { email: string; username: string; password: string; name: string }) =>
    api.post('/auth/register', data),
  login: (data: { email: string; password: string }) =>
    api.post('/auth/login', data),
  session: () => api.get('/auth/session'),
  changePassword: (data: { currentPassword: string; newPassword: string }) => api.post('/auth/change-password', data),
  sessions: () => api.get('/auth/sessions'),
  revokeSession: (id: string) => api.delete(`/auth/sessions/${id}`),
  logoutAll: () => api.post('/auth/logout-all'),
  logout: () => api.post('/auth/logout'),
  profile: () => api.get('/auth/profile'),
  verifyEmail: (token: string) => api.post('/auth/email/verify', { token }),
  sendVerification: () => api.post('/auth/email/send-verification'),
  forgotPassword: (email: string) => api.post('/auth/password/forgot', { email }),
  resetPassword: (token: string, newPassword: string) => api.post('/auth/password/reset', { token, newPassword }),
  mfaStatus: () => api.get('/auth/mfa/status'),
  mfaSetup: (password: string) => api.post('/auth/mfa/setup', { password }),
  mfaEnable: (code: string) => api.post('/auth/mfa/enable', { code }),
  mfaDisable: (password: string, code: string) => api.post('/auth/mfa/disable', { password, code }),
  mfaRecoveryCodes: (password: string, code: string) => api.post('/auth/mfa/recovery-codes', { password, code }),
  mfaVerify: (data: { mfaToken: string; code?: string; recoveryCode?: string }) => api.post('/auth/mfa/verify', data),
}

// ── Organizations API ───────────────────────────
export const orgsApi = {
  list: () => api.get('/organizations'),
  create: (name: string, description?: string) => api.post('/organizations', { name, description }),
  get: (id: string) => api.get(`/organizations/${id}`),
  update: (id: string, data: unknown) => api.patch(`/organizations/${id}`, data),
  members: (id: string) => api.get(`/organizations/${id}/members`),
  setRole: (id: string, userId: string, role: string) => api.patch(`/organizations/${id}/members/${userId}`, { role }),
  removeMember: (id: string, userId: string) => api.delete(`/organizations/${id}/members/${userId}`),
  invite: (id: string, email: string, role: string) => api.post(`/organizations/${id}/invitations`, { email, role }),
  invitations: (id: string) => api.get(`/organizations/${id}/invitations`),
  revokeInvitation: (id: string, invId: string) => api.delete(`/organizations/${id}/invitations/${invId}`),
  myInvitations: () => api.get('/organizations/invitations/mine'),
  respond: (invId: string, accept: boolean) => api.post(`/organizations/invitations/${invId}/${accept ? 'accept' : 'reject'}`),
  conversations: (id: string) => api.get(`/organizations/${id}/conversations`),
  createConversation: (id: string, name: string, memberIds: string[]) => api.post(`/organizations/${id}/conversations`, { name, memberIds }),
  activity: (id: string) => api.get(`/organizations/${id}/activity`),
}

// ── Users API ───────────────────────────────────
export const usersApi = {
  search: (q: string) => api.get(`/users/search?q=${encodeURIComponent(q)}`),
  getById: (id: string) => api.get(`/users/${id}`),
}

// ── Conversations API ───────────────────────────
export const conversationsApi = {
  getAll: () => api.get('/conversations'),
  getById: (id: string) => api.get(`/conversations/${id}`),
  create: (data: { type: string; name?: string; memberIds: string[] }) =>
    api.post('/conversations', data),
  getMessages: (id: string, o: { cursor?: string; after?: string; limit?: number } = {}) =>
    api.get(`/conversations/${id}/messages`, { params: o }),
  sendMessage: (id: string, data: { type?: string; content?: string; mediaId?: string }) =>
    api.post(`/conversations/${id}/messages`, data),
}

// ── Media API ───────────────────────────────────
export const mediaApi = {
  // (All uploads use e2eeClient.secureSend: chunked, resumable, encrypted in the browser.)

  // Revoke all access to media
  revoke: (id: string, targetUserId?: string) => api.post(`/media/${id}/revoke`, { targetUserId }),

  // Generate secure link with optional passphrase & max views
  createLink: (id: string, data: { expirationMinutes?: number; maxViews?: number; passphrase?: string; linkEnvelope?: { iv: string; wrapped: string } }) =>
    api.post(`/media/${id}/link`, data),

  // Access media by secure link token
  getLinkAccess: (token: string, passphrase?: string) =>
    axios.get(`/api/media/link/${token}`, {
      headers: passphrase ? { 'x-passphrase': passphrase } : {},
    }),

  // Get audit log for media
  getAudit: (id: string) => api.get(`/media/${id}/audit`),

  // Non-counting metadata (no view consumed, no key/ciphertext returned)
  getMeta: (id: string) => api.get(`/media/${id}/meta`),
}

// ── Recipient public keys ───────────────────────
export const keysApi = {
  forConversation: (conversationId: string) => api.get(`/keys/conversations/${conversationId}`),
  listMine: () => api.get('/keys/me'),
}

// ── E2EE transport (used by e2ee/client.ts) ─────
const e2eeTransport: E2eeApi = {
  getMyKeys: async () => (await api.get('/keys/me')).data,
  registerKey: async (b) => (await api.post('/keys', { publicKey: b.publicKey, signingPublicKey: b.signingPublicKey, algorithm: 'ECDH-P256' })).data,
  rotateKey: async (b, currentPassword) => (await api.post('/keys/rotate', { publicKey: b.publicKey, signingPublicKey: b.signingPublicKey, currentPassword })).data,
  getActiveKey: async (userId) => (await api.get(`/keys/users/${userId}/active`)).data,
  getBackup: async () => {
    try { return (await api.get('/keys/backup')).data } catch (e: any) { if (e?.response?.status === 404) return null; throw e }
  },
  putBackup: async (keyId, blob) => { await api.post('/keys/backup', { keyId, blob }) },
  getConversationKeys: async (id) => (await api.get(`/keys/conversations/${id}`)).data,
  uploadObject: (blob, o) => uploadBlob(blob, { ...o, ...transferCommon(), uploadsPath: '/transfer/uploads' }),
  finalizeE2ee: async (metadata) => (await api.post('/media/e2ee/finalize', metadata)).data,
  sendSecureMessage: async (conversationId, message) => (await api.post(`/conversations/${conversationId}/messages`, { type: 'SECURE_TEXT', message })).data,
  getMessages: async (conversationId, o = {}) => (await api.get(`/conversations/${conversationId}/messages`, { params: { cursor: o.cursor, after: o.after, limit: o.limit } })).data,
  sendMessage: async (id, data) => (await conversationsApi.sendMessage(id, data)).data,
  getMyEnvelopes: async (id) => (await api.get(`/media/${id}/envelope`)).data.envelopes,
  openMedia: async (id) => (await api.post(`/media/${id}/open`)).data,
  downloadObject: async (mediaId, sessionId, o) => {
    await downloadAndDecrypt({ ...o, ...transferCommon(), objectId: mediaId, objectPath: `/media/${mediaId}/ciphertext?session=${encodeURIComponent(sessionId)}` })
  },
  downloadLinkObject: async (linkToken, dl, o) => {
    // Anonymous: no cookies, no CSRF; authorised only by the link's short-lived download token.
    await downloadAndDecrypt({ ...o, baseUrl: '/api', requestInit: () => ({ credentials: 'omit' }), objectId: linkToken, objectPath: `/media/link/${linkToken}/ciphertext?dl=${encodeURIComponent(dl)}` })
  },
}

/** Cookie-authenticated fetch settings for the transfer client (same-origin; CSRF token only ever lives in memory). */
function transferCommon() {
  return { baseUrl: '/api', requestInit: (): RequestInit => ({ credentials: 'include', headers: csrfToken ? { 'X-CSRF-Token': csrfToken } : {} }) }
}

export const e2eeClient = new E2eeClient(e2eeTransport, indexedDbKeyStore, indexedDbTrustStore, {
  pending: indexedDbPendingStore,
  ledgers: (mediaId) => new IndexedDbLedgerStore(mediaId), // durable, authenticated resume ledger (nonce-reuse protection)
})
