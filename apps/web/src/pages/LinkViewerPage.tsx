import { useState, useEffect, useRef, useCallback } from 'react'
import { useParams } from 'react-router-dom'
import { Lock, Shield, Clock, AlertTriangle, Key } from 'lucide-react'
import { mediaApi, e2eeClient } from '../api'
import { describeError } from '../e2ee/errors'

/** Previews are decrypted into memory; larger files are refused rather than risking the tab. */
const MAX_PREVIEW_BYTES = 256 * 1024 * 1024

interface LinkMediaPayload {
  media: {
    id: string
    filename: string
    mimeType: string
    fileSize: number
    ciphertextSize: number
    partsRoot: string
    encryptionAlgorithm: string
    encryptionVersion?: number
    owner: { name: string; username: string }
  }
  linkEnvelope: { iv: string; wrapped: string }
  download: { token: string; expiresAt: string }
  policy?: {
    watermarkRequired?: boolean
    downloadDisabled?: boolean
    maxViewingDurationSecs?: number
  }
}

export default function LinkViewerPage() {
  const { linkId } = useParams<{ linkId: string }>()
  const [passphrase, setPassphrase] = useState('')
  const [requiresPassphrase, setRequiresPassphrase] = useState(false)
  const [status, setStatus] = useState<'prompt' | 'loading' | 'viewing' | 'expired' | 'error'>('prompt')
  const [errorMsg, setErrorMsg] = useState('')
  const [decryptedUrl, setDecryptedUrl] = useState<string | null>(null)
  const [payload, setPayload] = useState<LinkMediaPayload | null>(null)
  const [sessionCountdown, setSessionCountdown] = useState<number | null>(null)
  const sessionRef = useRef<ReturnType<typeof setInterval> | null>(null)

  // Cleanup decrypted media blob URL from memory on unmount/change
  useEffect(() => {
    return () => {
      if (decryptedUrl) {
        URL.revokeObjectURL(decryptedUrl)
      }
    }
  }, [decryptedUrl])

  const fetchLinkMedia = useCallback(async (pass?: string) => {
    if (!linkId) return
    setStatus('loading')
    setErrorMsg('')
    try {
      const res = await mediaApi.getLinkAccess(linkId, pass || passphrase)
      const data: LinkMediaPayload = res.data
      setPayload(data)

      // The key is wrapped under a secret that exists only in the URL #fragment (never sent to the server). The ciphertext is
      // streamed in ranges with a short-lived download token and decrypted + verified incrementally.
      const secret = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('k')
      if (!secret) {
        setStatus('error')
        setErrorMsg('This link is incomplete: the part after "#" is missing. Ask the sender for the full link.')
        return
      }
      if (data.media.fileSize > MAX_PREVIEW_BYTES) {
        setStatus('error')
        setErrorMsg('This file is too large to open in the browser from a link.')
        return
      }
      const out = await e2eeClient.decryptFromLink(data, linkId, secret)
      const url = URL.createObjectURL(new Blob([out.blob!], { type: data.media.mimeType }))
      setDecryptedUrl(url)
      setStatus('viewing')
    } catch (err: any) {
      const msg = err?.response?.data?.message || (err?.name === 'E2eeError' ? describeError(err) : err?.message) || 'Failed to decrypt secure link.'
      if (msg === 'PASSPHRASE_REQUIRED') {
        setRequiresPassphrase(true)
        setStatus('prompt')
      } else if (msg === 'ACCESS_DENIED') {
        // Deliberately generic: the server does not say whether the link expired, was revoked, used up, or the passphrase was wrong.
        if (passphrase) {
          setRequiresPassphrase(true)
          setStatus('prompt')
          setErrorMsg('Incorrect passphrase, or this link is no longer available.')
        } else {
          setStatus('expired')
          setErrorMsg('This link is no longer available. It may have expired, been revoked, or reached its view limit.')
        }
      } else if (msg.includes('expired') || msg.includes('limit')) {
        setStatus('expired')
        setErrorMsg(msg)
      } else {
        setStatus('error')
        setErrorMsg(msg)
      }
    }
  }, [linkId, passphrase])

  useEffect(() => {
    fetchLinkMedia()
  }, [linkId])

  // Session countdown timer if configured by policy
  useEffect(() => {
    if (status !== 'viewing' || !payload?.policy?.maxViewingDurationSecs) return
    setSessionCountdown(payload.policy.maxViewingDurationSecs)
    sessionRef.current = setInterval(() => {
      setSessionCountdown(prev => {
        if (prev == null || prev <= 1) {
          if (sessionRef.current) clearInterval(sessionRef.current)
          setStatus('expired')
          setDecryptedUrl(null)
          return 0
        }
        return prev - 1
      })
    }, 1000)
    return () => { if (sessionRef.current) clearInterval(sessionRef.current) }
  }, [status, payload])

  const handleSubmitPassphrase = (e: React.FormEvent) => {
    e.preventDefault()
    fetchLinkMedia(passphrase)
  }

  if (status === 'loading') {
    return (
      <div className="viewer-page">
        <div className="viewer-loading">
          <Lock size={44} className="pulse" />
          <p>Decrypting secure link...</p>
        </div>
      </div>
    )
  }

  if (status === 'expired') {
    return (
      <div className="viewer-page">
        <div className="viewer-error">
          <Clock size={48} color="#ef4444" />
          <h2>LINK EXPIRED OR EXHAUSTED</h2>
          <p>{errorMsg || 'This secure access link is no longer valid.'}</p>
        </div>
      </div>
    )
  }

  if (status === 'error') {
    return (
      <div className="viewer-page">
        <div className="viewer-error">
          <AlertTriangle size={48} color="#ef4444" />
          <h2>ACCESS DENIED</h2>
          <p>{errorMsg}</p>
        </div>
      </div>
    )
  }

  if (status === 'prompt' && requiresPassphrase) {
    return (
      <div className="viewer-page">
        <div className="viewer-loading" style={{ maxWidth: 400 }}>
          <Shield size={44} color="#6366f1" />
          <h2>PASSPHRASE PROTECTED</h2>
          <p className="text-secondary" style={{ fontSize: '0.9rem', marginBottom: 20 }}>
            This media is protected with an additional access passphrase.
          </p>
          <form onSubmit={handleSubmitPassphrase} style={{ width: '100%' }}>
            <div style={{ position: 'relative', marginBottom: 16 }}>
              <Key size={18} style={{ position: 'absolute', left: 12, top: 12, color: '#94a3b8' }} />
              <input
                type="password"
                placeholder="Enter link passphrase"
                value={passphrase}
                onChange={e => setPassphrase(e.target.value)}
                style={{
                  width: '100%',
                  padding: '10px 12px 10px 38px',
                  borderRadius: 8,
                  border: '1px solid var(--border-color)',
                  background: 'var(--bg-secondary)',
                  color: 'white',
                }}
                required
              />
            </div>
            {errorMsg && <p style={{ color: '#ef4444', fontSize: '0.85rem', marginBottom: 12 }}>{errorMsg}</p>}
            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: '100%', padding: 12, fontWeight: 600 }}
            >
              Decrypt & View Media
            </button>
          </form>
        </div>
      </div>
    )
  }

  return (
    <div className="viewer-page">
      <div className="viewer-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <Shield size={20} color="#6366f1" />
          <span style={{ fontWeight: 600 }}>{payload?.media.filename}</span>
        </div>
        {sessionCountdown != null && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, color: '#ef4444', fontWeight: 600 }}>
            <Clock size={16} />
            <span>{Math.floor(sessionCountdown / 60)}:{ (sessionCountdown % 60).toString().padStart(2, '0') }</span>
          </div>
        )}
      </div>

      <div className="viewer-content">
        {payload?.policy?.watermarkRequired && (
          <div
            className="watermark-overlay"
            style={{
              position: 'absolute',
              top: '40%',
              left: '30%',
              pointerEvents: 'none',
              opacity: 0.25,
              fontSize: '1.2rem',
              fontWeight: 700,
              color: 'white',
              transform: 'rotate(-25deg)',
              userSelect: 'none',
            }}
          >
            SECURE ACCESS LINK • {payload.media.owner.name}
          </div>
        )}

        {decryptedUrl && payload?.media.mimeType.startsWith('image/') && (
          <img src={decryptedUrl} alt="Secure Media" style={{ maxWidth: '100%', maxHeight: '80vh', objectFit: 'contain' }} />
        )}
        {decryptedUrl && payload?.media.mimeType.startsWith('video/') && (
          <video src={decryptedUrl} controls autoPlay style={{ maxWidth: '100%', maxHeight: '80vh' }} />
        )}
        {decryptedUrl && payload?.media.mimeType.startsWith('audio/') && (
          <audio src={decryptedUrl} controls autoPlay style={{ width: '80%' }} />
        )}
        {decryptedUrl && !payload?.media.mimeType.startsWith('image/') && !payload?.media.mimeType.startsWith('video/') && !payload?.media.mimeType.startsWith('audio/') && (
          <div style={{ textAlign: 'center', padding: 40 }}>
            <Lock size={48} color="#6366f1" />
            <h3 style={{ marginTop: 16 }}>{payload?.media.filename}</h3>
            <p className="text-secondary">Decrypted in-memory blob ({payload?.media.mimeType})</p>
          </div>
        )}
      </div>
    </div>
  )
}
