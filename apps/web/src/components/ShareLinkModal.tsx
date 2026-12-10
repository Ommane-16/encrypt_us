import { useState } from 'react'
import { X, Link2, Copy, Check, QrCode, Lock, Clock, Eye } from 'lucide-react'
import QRCode from 'qrcode'
import { mediaApi, e2eeClient } from '../api'
import { describeError } from '../e2ee/errors'

interface Props {
  mediaId: string
  filename: string
  isE2ee?: boolean
  userId?: string
  onClose: () => void
}

export default function ShareLinkModal({ mediaId, filename, isE2ee, userId, onClose }: Props) {
  const [expirationMinutes, setExpirationMinutes] = useState(60)
  const [maxViews, setMaxViews] = useState<number | ''>(1)
  const [passphrase, setPassphrase] = useState('')
  const [generatedUrl, setGeneratedUrl] = useState('')
  const [qrDataUrl, setQrDataUrl] = useState('')
  const [isCopied, setIsCopied] = useState(false)
  const [isLoading, setIsLoading] = useState(false)
  const [error, setError] = useState('')

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault()
    setIsLoading(true)
    setError('')
    if (passphrase && passphrase.length < 8) {
      setError('Passphrase must be at least 8 characters')
      setIsLoading(false)
      return
    }
    try {
      // E2EE media: wrap the file key under a random link secret. The secret lives ONLY in the URL #fragment,
      // which browsers never send to servers. Anyone holding the complete link can open the media (bearer link).
      let linkEnvelope: { iv: string; wrapped: string } | undefined
      let fragment = ''
      if (isE2ee) {
        if (!userId) throw new Error('Not signed in')
        const made = await e2eeClient.createLinkEnvelope({ userId, mediaId })
        linkEnvelope = made.linkEnvelope
        fragment = `#k=${made.secretFragment}`
      }
      const res = await mediaApi.createLink(mediaId, {
        expirationMinutes,
        maxViews: maxViews === '' ? undefined : Number(maxViews),
        passphrase: passphrase || undefined,
        linkEnvelope,
      })
      const fullUrl = `${window.location.origin}/link/${res.data.linkId}${fragment}`
      setGeneratedUrl(fullUrl)
      try {
        const qr = await QRCode.toDataURL(fullUrl, { width: 180, margin: 2 })
        setQrDataUrl(qr)
      } catch (qrErr) {
        console.error('Local QR generation error:', qrErr)
      }
    } catch (err: any) {
      setError(err?.response?.data?.message || (err?.name === 'E2eeError' ? describeError(err) : 'Failed to generate link'))
    } finally {
      setIsLoading(false)
    }
  }

  const handleCopy = () => {
    navigator.clipboard.writeText(generatedUrl)
    setIsCopied(true)
    setTimeout(() => setIsCopied(false), 2000)
  }

  return (
    <div className="modal-backdrop" style={{
      position: 'fixed',
      top: 0, left: 0, right: 0, bottom: 0,
      background: 'rgba(0,0,0,0.75)',
      backdropFilter: 'blur(8px)',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      zIndex: 1000,
    }}>
      <div className="modal-container" style={{
        width: '100%',
        maxWidth: 480,
        background: 'var(--bg-secondary)',
        border: '1px solid var(--border-color)',
        borderRadius: 16,
        padding: 24,
        color: 'white',
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <Link2 size={22} color="#6366f1" />
            <h3 style={{ margin: 0, fontSize: '1.15rem' }}>Generate Secure Access Link</h3>
          </div>
          <button onClick={onClose} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>
            <X size={20} />
          </button>
        </div>

        <p className="text-secondary" style={{ fontSize: '0.88rem', marginBottom: 16 }}>
          Media: <strong>{filename}</strong>
        </p>

        {!generatedUrl ? (
          <form onSubmit={handleGenerate}>
            <div style={{ marginBottom: 16 }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.85rem', marginBottom: 6, color: '#cbd5e1' }}>
                <Clock size={14} /> Expiration
              </label>
              <select
                value={expirationMinutes}
                onChange={e => setExpirationMinutes(Number(e.target.value))}
                style={{
                  width: '100%', padding: '10px 12px', borderRadius: 8,
                  border: '1px solid var(--border-color)', background: '#0f172a', color: 'white'
                }}
              >
                <option value={15}>15 minutes</option>
                <option value={60}>1 hour</option>
                <option value={1440}>24 hours</option>
                <option value={10080}>7 days</option>
              </select>
            </div>

            <div style={{ marginBottom: 16 }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.85rem', marginBottom: 6, color: '#cbd5e1' }}>
                <Eye size={14} /> Maximum View Limit
              </label>
              <input
                type="number"
                min="1"
                placeholder="1 (single-use)"
                value={maxViews}
                onChange={e => setMaxViews(e.target.value ? Number(e.target.value) : '')}
                style={{
                  width: '100%', padding: '10px 12px', borderRadius: 8,
                  border: '1px solid var(--border-color)', background: '#0f172a', color: 'white'
                }}
              />
            </div>

            <div style={{ marginBottom: 20 }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.85rem', marginBottom: 6, color: '#cbd5e1' }}>
                <Lock size={14} /> Passphrase Protection (Optional)
              </label>
              <input
                type="password"
                placeholder="Optional passphrase (8+ characters)"
                value={passphrase}
                onChange={e => setPassphrase(e.target.value)}
                style={{
                  width: '100%', padding: '10px 12px', borderRadius: 8,
                  border: '1px solid var(--border-color)', background: '#0f172a', color: 'white'
                }}
              />
            </div>

            {error && <p style={{ color: '#ef4444', fontSize: '0.85rem', marginBottom: 12 }}>{error}</p>}

            <button
              type="submit"
              disabled={isLoading}
              className="btn btn-primary"
              style={{ width: '100%', padding: 12, fontWeight: 600 }}
            >
              {isLoading ? 'Generating Link...' : 'Create Secure Link & QR'}
            </button>
          </form>
        ) : (
          <div>
            <div style={{ marginBottom: 16 }}>
              <label style={{ fontSize: '0.85rem', color: '#cbd5e1', marginBottom: 6, display: 'block' }}>
                Shareable Link
              </label>
              <div style={{ display: 'flex', gap: 8 }}>
                <input
                  type="text"
                  readOnly
                  value={generatedUrl}
                  style={{
                    flex: 1, padding: '10px 12px', borderRadius: 8,
                    border: '1px solid var(--border-color)', background: '#0f172a', color: '#38bdf8',
                    fontSize: '0.85rem', fontFamily: 'monospace'
                  }}
                />
                <button
                  onClick={handleCopy}
                  className="btn btn-secondary"
                  style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '0 16px' }}
                >
                  {isCopied ? <Check size={16} color="#4ade80" /> : <Copy size={16} />}
                  {isCopied ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>

            <div style={{ textAlign: 'center', marginTop: 24, padding: 16, background: '#0f172a', borderRadius: 12 }}>
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 6, marginBottom: 12, color: '#94a3b8', fontSize: '0.85rem' }}>
                <QrCode size={16} /> Scan QR Code
              </div>
              {qrDataUrl ? (
                <img
                  src={qrDataUrl}
                  alt="QR Code"
                  style={{ width: 160, height: 160, borderRadius: 8, border: '4px solid white' }}
                />
              ) : (
                <div style={{ height: 160, display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#64748b' }}>
                  Generating QR...
                </div>
              )}
            </div>

            <button
              onClick={onClose}
              className="btn btn-primary"
              style={{ width: '100%', marginTop: 20, padding: 12 }}
            >
              Done
            </button>
          </div>
        )}
      </div>
    </div>
  )
}
