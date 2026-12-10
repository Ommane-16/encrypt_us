import { useState } from 'react'
import { Lock, Shield, Clock, Eye, Download, Trash2, ExternalLink, Link2 } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import { mediaApi } from '../api'
import ShareLinkModal from './ShareLinkModal'
import { useAuth } from '../AuthContext'

interface MediaInfo {
  id: string
  filename: string
  mimeType: string
  fileSize: number | bigint
  encryptionAlgorithm: string
  encryptionVersion?: number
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

interface Props {
  media: MediaInfo
  messageId: string
  isSent: boolean
  createdAt: string
  onRevoke?: () => void
}

function formatBytes(bytes: number | bigint) {
  const n = Number(bytes)
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`
}

function getExpiryText(policy?: MediaInfo['policy']) {
  if (!policy?.expirationDate) return null
  const exp = new Date(policy.expirationDate)
  const now = new Date()
  if (exp < now) return 'Expired'
  const diff = exp.getTime() - now.getTime()
  const hours = Math.floor(diff / 3600000)
  const mins = Math.floor((diff % 3600000) / 60000)
  if (hours > 0) return `Expires in ${hours}h ${mins}m`
  return `Expires in ${mins}m`
}

function getMediaType(mimeType: string) {
  if (mimeType.startsWith('video/')) return 'VIDEO'
  if (mimeType.startsWith('image/')) return 'IMAGE'
  if (mimeType.startsWith('audio/')) return 'AUDIO'
  return 'FILE'
}

export default function SecureMediaCard({ media, isSent, onRevoke }: Props) {
  const navigate = useNavigate()
  const { user } = useAuth()
  const [isRevoking, setIsRevoking] = useState(false)
  const [showShareModal, setShowShareModal] = useState(false)
  const [isRevoked, setIsRevoked] = useState(
    media.recipients?.some(r => r.isRevoked) || false
  )
  const policy = media.policy
  const expiryText = getExpiryText(policy)
  const isExpired = expiryText === 'Expired'
  const mediaType = getMediaType(media.mimeType)
  const preset = policy?.securityPreset || 'STANDARD'

  const handleRevoke = async () => {
    if (!confirm('Revoke access to this media? Recipients will immediately lose access.')) return
    setIsRevoking(true)
    try {
      await mediaApi.revoke(media.id)
      setIsRevoked(true)
      onRevoke?.()
    } catch (err: any) {
      alert(err?.response?.data?.message || 'Revocation failed.')
    } finally {
      setIsRevoking(false)
    }
  }

  const handleView = () => {
    navigate(`/secure/${media.id}`)
  }

  return (
    <div className={`secure-media-card${isExpired || isRevoked ? ' expired' : ''}`}>
      <div className="secure-media-header">
        <Lock size={16} />
        SECURE {mediaType}
        <span className={`preset-tag preset-${preset.toLowerCase()}`}>{preset}</span>
      </div>

      <div className="secure-media-filename">{media.filename}</div>
      <div className="secure-media-size">{formatBytes(media.fileSize)}</div>

      <div className="secure-media-tags">
        <div className="secure-media-tag">
          <Shield size={12} />
          <span>{media.encryptionVersion === 1 ? 'Recipient-key encrypted (AES-256-GCM)' : 'Legacy server-key encrypted — not end-to-end'}</span>
        </div>
        {expiryText && (
          <div className={`secure-media-tag${isExpired ? ' danger' : ''}`}>
            <Clock size={12} />
            <span>{expiryText}</span>
          </div>
        )}
        {policy?.maxViews != null && (
          <div className="secure-media-tag">
            <Eye size={12} />
            <span>Max {policy.maxViews} {policy.maxViews === 1 ? 'view' : 'views'}</span>
          </div>
        )}
        {policy?.downloadDisabled && (
          <div className="secure-media-tag">
            <Download size={12} />
            <span>Download disabled</span>
          </div>
        )}
        {policy?.watermarkRequired && (
          <div className="secure-media-tag secure">
            <span>🔵 Dynamic watermark</span>
          </div>
        )}
      </div>

      {isRevoked ? (
        <div className="secure-media-revoked">
          <Lock size={14} />
          Access Revoked
        </div>
      ) : isExpired ? (
        <div className="secure-media-revoked expired">
          <Clock size={14} />
          Expired
        </div>
      ) : (
        <div className="secure-media-actions">
          {!isSent && (
            <button
              className="btn btn-secure btn-full"
              onClick={handleView}
              id={`view-secure-${media.id}`}
            >
              <Lock size={14} />
              Verify &amp; View
            </button>
          )}
          {isSent && (
            <>
              <button
                className="btn btn-secondary"
                onClick={handleView}
                id={`preview-secure-${media.id}`}
              >
                <ExternalLink size={14} />
                Preview
              </button>
              <button
                className="btn btn-secondary"
                onClick={() => setShowShareModal(true)}
                id={`share-secure-${media.id}`}
              >
                <Link2 size={14} />
                Share Link
              </button>
              <button
                className="btn btn-danger"
                onClick={handleRevoke}
                disabled={isRevoking}
                id={`revoke-secure-${media.id}`}
              >
                <Trash2 size={14} />
                {isRevoking ? 'Revoking…' : 'Revoke'}
              </button>
            </>
          )}
          {showShareModal && (
            <ShareLinkModal
              mediaId={media.id}
              filename={media.filename}
              isE2ee={media.encryptionVersion === 1}
              userId={user?.id}
              onClose={() => setShowShareModal(false)}
            />
          )}
        </div>
      )}
    </div>
  )
}
