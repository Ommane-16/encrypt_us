import { useState, useEffect, useRef, useCallback } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { Lock, Shield, Clock, AlertTriangle, ChevronLeft } from 'lucide-react'
import { mediaApi, e2eeClient } from '../api'
import { E2eeError, describeError } from '../e2ee/errors'
import { canStreamToDisk, createFileSink, saveBlob } from '../e2ee/sinks'
import { useAuth } from '../AuthContext'

interface MediaDetail {
  id: string
  filename: string
  mimeType: string
  fileSize: number
  encryptionAlgorithm: string
  encryptionVersion?: number
  policy?: {
    expirationDate?: string
    maxViews?: number
    maxViewingDurationSecs?: number
    watermarkRequired?: boolean
    downloadDisabled?: boolean
    securityPreset?: string
    auditAccess?: boolean
  }
  myRecipient?: {
    viewCount: number
    isRevoked: boolean
    firstAccessAt?: string
  }
}

function formatCountdown(secs: number) {
  const m = Math.floor(secs / 60).toString().padStart(2, '0')
  const s = (secs % 60).toString().padStart(2, '0')
  return `${m}:${s}`
}

// Watermark positions cycle over time
/** In-browser previews are decrypted into memory; larger files can only be streamed to disk (when policy allows downloads). */
const MAX_PREVIEW_BYTES = 256 * 1024 * 1024

const WATERMARK_POSITIONS = [
  { top: '15%', left: '10%' },
  { top: '70%', left: '60%' },
  { top: '40%', left: '35%' },
  { top: '20%', left: '65%' },
  { top: '75%', left: '15%' },
]

export default function SecureViewerPage() {
  const { mediaId } = useParams<{ mediaId: string }>()
  const navigate = useNavigate()
  const { user } = useAuth()
  const [media, setMedia] = useState<MediaDetail | null>(null)
  const [status, setStatus] = useState<'loading' | 'ready' | 'viewing' | 'expired' | 'revoked' | 'limit' | 'error'>('loading')
  const [errorMsg, setErrorMsg] = useState('')
  const [countdown, setCountdown] = useState<number | null>(null)
  const [sessionCountdown, setSessionCountdown] = useState<number | null>(null)
  const [watermarkPos, setWatermarkPos] = useState(0)
  const [sessionId, setSessionId] = useState<string | null>('SESSION-' + Math.random().toString(36).substring(2, 8).toUpperCase())
  const [decryptedUrl, setDecryptedUrl] = useState<string | null>(null)
  const [blob, setBlob] = useState<Blob | null>(null)
  const [pct, setPct] = useState(0)
  const [sender, setSender] = useState<{ status: string; name?: string } | null>(null)
  const [progressLabel, setProgressLabel] = useState('')
  const countdownRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const sessionRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const watermarkRef = useRef<ReturnType<typeof setInterval> | null>(null)

  // Cleanup decrypted media blob URL from memory on unmount/change
  useEffect(() => {
    return () => {
      if (decryptedUrl) {
        URL.revokeObjectURL(decryptedUrl)
      }
    }
  }, [decryptedUrl])

  // Watermark position cycling
  useEffect(() => {
    if (status !== 'viewing') return
    watermarkRef.current = setInterval(() => {
      setWatermarkPos(p => (p + 1) % WATERMARK_POSITIONS.length)
    }, 7000)
    return () => { if (watermarkRef.current) clearInterval(watermarkRef.current) }
  }, [status])

  const loadMedia = useCallback(async () => {
    if (!mediaId) return
    try {
      // Non-counting metadata first: tells us which encryption path this media uses without consuming a view.
      const metaRes = await mediaApi.getMeta(mediaId)
      const meta = metaRes.data
      if (meta.encryptionVersion === 1) {
        setMedia({
          id: meta.id,
          filename: meta.filename,
          mimeType: meta.mimeType,
          fileSize: Number(meta.fileSize),
          encryptionAlgorithm: meta.encryptionAlgorithm,
          encryptionVersion: 1,
          policy: meta.policy,
          myRecipient: meta.myRecipient,
        })
        if (meta.myRecipient?.isRevoked) { setStatus('revoked'); return }
        if (meta.policy?.expirationDate) {
          const diff = Math.floor((new Date(meta.policy.expirationDate).getTime() - Date.now()) / 1000)
          setCountdown(Math.max(0, diff))
          if (diff <= 0) { setStatus('expired'); return }
        }
        setStatus('ready')
        return
      }

      setErrorMsg('This item uses an unsupported legacy format and cannot be opened.')
      setStatus('error')
    } catch (err: any) {
      const msg = err?.response?.data?.message || err?.message || 'Failed to load media.'
      if (msg.includes('revoked')) setStatus('revoked')
      else if (msg.includes('expired')) setStatus('expired')
      else if (msg.includes('limit')) setStatus('limit')
      else {
        setErrorMsg(msg)
        setStatus('error')
      }
    }
  }, [mediaId])

  useEffect(() => {
    loadMedia()
  }, [loadMedia])

  // Countdown timer effect
  useEffect(() => {
    if (countdown == null || countdown <= 0) return
    countdownRef.current = setInterval(() => {
      setCountdown(prev => (prev && prev > 1 ? prev - 1 : 0))
    }, 1000)
    return () => { if (countdownRef.current) clearInterval(countdownRef.current) }
  }, [countdown])

  // Enforce the viewing-duration limit in the UI (the server independently stops releasing ciphertext after the window)
  useEffect(() => {
    if (status !== 'viewing' || sessionCountdown == null) return
    if (sessionCountdown <= 0) {
      setDecryptedUrl(null)
      setStatus('expired')
      return
    }
    const t = setTimeout(() => setSessionCountdown(c => (c == null ? c : c - 1)), 1000)
    return () => clearTimeout(t)
  }, [status, sessionCountdown])

  const progress = (label: string, p: number) => { setProgressLabel(label); setPct(p) }

  const handleStartViewing = async () => {
    if (!mediaId || !media) return
    if (media.fileSize > MAX_PREVIEW_BYTES) {
      setErrorMsg('This file is too large to preview in the browser. Use "Save decrypted file" if the sender allowed downloads.')
      setStatus('error')
      return
    }
    try {
      setStatus('loading')
      // Unwraps the file key locally with this browser's private key, streams ciphertext in ranges, and decrypts and
      // authenticates every chunk locally. The unwrapped key is never sent anywhere.
      const result = await e2eeClient.openAndDecrypt({ userId: user!.id, mediaId, onProgress: progress })
      setSessionId(result.sessionId)
      setSender(result.sender)
      if (result.policy?.maxViewingDurationSecs) setSessionCountdown(result.policy.maxViewingDurationSecs)
      setBlob(result.blob ?? null)
      setDecryptedUrl(URL.createObjectURL(new Blob([result.blob!], { type: result.media.mimeType })))
      setStatus('viewing')
    } catch (err: unknown) {
      if (err instanceof E2eeError) {
        if (err.code === 'ACCESS_REVOKED') { setStatus('revoked'); return }
        if (err.code === 'ACCESS_EXPIRED') { setStatus('expired'); return }
        if (err.code === 'VIEW_LIMIT') { setStatus('limit'); return }
      }
      setErrorMsg(describeError(err))
      setStatus('error')
    }
  }

  /** Only offered when the sender's policy allows downloads. Large files stream straight to disk with bounded memory. */
  const handleSave = async () => {
    if (!mediaId || !media) return
    try {
      if (blob) { saveBlob(blob, media.filename); return }
      if (!canStreamToDisk()) { setErrorMsg('Your browser cannot stream large files to disk. Use a Chromium-based browser.'); setStatus('error'); return }
      const sink = await createFileSink(media.filename) // opens the save dialog (user gesture)
      setStatus('loading')
      await e2eeClient.openAndDecrypt({ userId: user!.id, mediaId, sink, onProgress: progress })
      setStatus('ready')
    } catch (err: unknown) {
      if ((err as any)?.name === 'AbortError') return // dialog dismissed
      setErrorMsg(describeError(err)); setStatus('error')
    }
  }

  const handleClose = () => {
    if (decryptedUrl) URL.revokeObjectURL(decryptedUrl)
    setDecryptedUrl(null)
    if (sessionRef.current) clearInterval(sessionRef.current)
    if (watermarkRef.current) clearInterval(watermarkRef.current)
    navigate(-1)
  }

  const pos = WATERMARK_POSITIONS[watermarkPos]
  const now = new Date().toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })
  const sessionCode = sessionId?.slice(-6).toUpperCase() || '------'

  if (status === 'loading') {
    return (
      <div className="viewer-page">
        <div className="viewer-loading">
          <Lock size={40} className="pulse" />
          <p>{progressLabel || 'Verifying secure access…'}</p>
          {pct > 0 && <progress value={pct} max={100} style={{ width: '16rem' }} aria-label="Download progress" />}
        </div>
      </div>
    )
  }

  if (status === 'revoked') {
    return <BlockedScreen icon="🔒" title="ACCESS REVOKED" message="The sender has revoked access to this media." />
  }
  if (status === 'expired') {
    return <BlockedScreen icon="⏱" title="SECURE SESSION EXPIRED" message="This media has expired and is no longer available." />
  }
  if (status === 'limit') {
    return <BlockedScreen icon="👁" title="VIEW LIMIT REACHED" message="You have reached the maximum number of views for this media." />
  }
  if (status === 'error') {
    return <BlockedScreen icon="🔒" title="ACCESS BLOCKED" message={errorMsg || 'Security policy check failed.'} />
  }

  return (
    <div className="viewer-page">
      {/* Header */}
      <div className="viewer-header">
        <button className="icon-btn" onClick={handleClose}>
          <ChevronLeft size={20} />
        </button>
        <div className="viewer-header-title">
          <Lock size={16} />
          <span>🔐 CONFIDENTIAL</span>
        </div>
        <div className="viewer-security-indicators">
          {countdown != null && countdown > 0 && (
            <span className="viewer-badge warning">
              <Clock size={12} /> Expires {formatCountdown(countdown)}
            </span>
          )}
          {sessionCountdown != null && status === 'viewing' && (
            <span className="viewer-badge danger">
              <Clock size={12} /> Session {formatCountdown(sessionCountdown)}
            </span>
          )}
          {sender && (
            <span className={`viewer-badge ${sender.status === 'VERIFIED' || sender.status === 'SELF' ? 'secure' : 'warning'}`} title="Sender identity is checked with a digital signature. 'Unverified' means you have not compared security numbers with this person.">
              {sender.status === 'SELF' ? 'Sent by you'
                : sender.status === 'VERIFIED' ? `Verified sender: ${sender.name ?? ''}`
                : sender.status === 'UNSIGNED_LEGACY' ? 'Sender not authenticated (older item)'
                : sender.status === 'PREVIOUS_KEY' ? `Signed with an earlier key of ${sender.name ?? 'sender'}`
                : `Sender key not verified: ${sender.name ?? ''}`}
            </span>
          )}
          <span className="viewer-badge secure">
            <Shield size={12} /> Encrypted for you
          </span>
        </div>
      </div>

      {/* Media info */}
      {status === 'ready' && (
        <div className="viewer-ready">
          <div className="viewer-file-card">
            <div className="viewer-file-icon">
              <Lock size={48} />
            </div>
            <h2>{media?.filename}</h2>
            <p className="viewer-file-meta">
              Recipient-key encrypted (AES-256-GCM) • {media?.policy?.securityPreset || 'STANDARD'} security
            </p>

            <div className="viewer-policy">
              {media?.policy?.maxViews && (
                <div className="policy-item">
                  <span>👁</span>
                  <span>
                    {media.myRecipient?.viewCount ?? 0} / {media.policy.maxViews} views used
                  </span>
                </div>
              )}
              {media?.policy?.maxViewingDurationSecs && (
                <div className="policy-item">
                  <span>⏱</span>
                  <span>
                    {Math.floor(media.policy.maxViewingDurationSecs / 60)}m session limit
                  </span>
                </div>
              )}
              {media?.policy?.watermarkRequired && (
                <div className="policy-item">
                  <span>🔵</span>
                  <span>Dynamic watermark active</span>
                </div>
              )}
              {media?.policy?.downloadDisabled && (
                <div className="policy-item">
                  <span>🚫</span>
                  <span>Download disabled</span>
                </div>
              )}
            </div>

            <div className="viewer-notice">
              <AlertTriangle size={14} />
              <span>
                This media is encrypted for your key. It is decrypted only in your browser and every part is integrity-checked against what the sender signed.{' '}
                The server enforces access policy. Browser-level controls <strong>cannot</strong> prevent
                screenshots or external recording.
              </span>
            </div>

            <button
              className="btn btn-secure btn-full"
              style={{ marginTop: '1.5rem' }}
              onClick={handleStartViewing}
              id="start-viewing-btn"
            >
              <Lock size={16} />
              Authenticate &amp; View
            </button>
            {media && media.policy?.downloadDisabled === false && (
              <button className="btn btn-secondary btn-full" style={{ marginTop: '0.75rem' }} onClick={handleSave} id="save-file-btn">
                Save decrypted file
              </button>
            )}
          </div>
        </div>
      )}

      {/* Viewing area */}
      {status === 'viewing' && decryptedUrl && (
        <div className="viewer-content">
          {/* Watermark */}
          {media?.policy?.watermarkRequired && (
            <div
              className="watermark"
              style={{ top: pos.top, left: pos.left }}
              aria-hidden="true"
            >
              <div className="watermark-line">CONFIDENTIAL</div>
              <div className="watermark-line">AUTHORIZED VIEWER:</div>
              <div className="watermark-line bold">{user?.name?.toUpperCase()}</div>
              <div className="watermark-line">SESSION: {sessionCode}</div>
              <div className="watermark-line">{now}</div>
            </div>
          )}

          {/* Media rendering */}
          <div className="viewer-media-container" onContextMenu={e => e.preventDefault()}>
            {media?.mimeType.startsWith('video/') && (
              <video
                src={decryptedUrl}
                controls
                controlsList="nodownload nofullscreen"
                disablePictureInPicture
                className="viewer-video"
                id="secure-video"
              />
            )}
            {media?.mimeType.startsWith('image/') && (
              <img
                src={decryptedUrl}
                alt={media.filename}
                className="viewer-image"
                draggable={false}
                id="secure-image"
              />
            )}
            {media?.mimeType.startsWith('audio/') && (
              <audio
                src={decryptedUrl}
                controls
                controlsList="nodownload"
                className="viewer-audio"
                id="secure-audio"
              />
            )}
            {!media?.mimeType.startsWith('video/') &&
              !media?.mimeType.startsWith('image/') &&
              !media?.mimeType.startsWith('audio/') && (
              <div className="viewer-file-display">
                <Lock size={48} />
                <p>File decrypted in memory</p>
                <p className="viewer-file-name">{media?.filename}</p>
                <p className="viewer-notice-small">
                  This file type cannot be previewed inline.{media?.policy?.downloadDisabled === false ? ' Use “Save decrypted file” from the previous screen.' : ' Download is disabled by policy.'}
                </p>
              </div>
            )}
          </div>

          {/* Info bar */}
          <div className="viewer-info-bar">
            <span>🔐 ENCRYPTED</span>
            <span>✓ AUTHORIZED</span>
            <span>✓ SECURE SESSION</span>
            {sessionCountdown != null && (
              <span className="danger">⏱ EXPIRES IN {formatCountdown(sessionCountdown)}</span>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

function BlockedScreen({ icon, title, message }: { icon: string; title: string; message: string }) {
  const navigate = useNavigate()
  return (
    <div className="viewer-page">
      <div className="viewer-blocked">
        <div className="viewer-blocked-icon">{icon}</div>
        <h2>{title}</h2>
        <p>{message}</p>
        <button className="btn btn-secondary" onClick={() => navigate(-1)}>
          <ChevronLeft size={16} /> Go back
        </button>
      </div>
    </div>
  )
}
