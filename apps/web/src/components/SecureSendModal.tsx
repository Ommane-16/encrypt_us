import { useState, useRef, useEffect } from 'react'
import {
  X, Lock, Upload, Shield, Eye, Clock, Download,
  Forward, Droplets, FileText, Video, Image, Music,
  File, AlertTriangle, CheckCircle2, Send
} from 'lucide-react'
import { e2eeClient, keysApi } from '../api'
import { E2eeError, describeError } from '../e2ee/errors'

interface Props {
  conversationId: string
  conversation: any
  currentUserId: string
  onClose: () => void
  onSent: (msg: any) => void
}

type Preset = 'STANDARD' | 'HIGH' | 'MAXIMUM'

interface SecurityConfig {
  preset: Preset
  expirationHours: number | 'custom'
  customExpirationHours: number
  maxViews: number | null
  maxViewingDurationSecs: number | null
  downloadDisabled: boolean
  forwardDisabled: boolean
  watermarkRequired: boolean
  screenshotWarning: boolean
  auditAccess: boolean
}

const PRESETS: Record<Preset, Partial<SecurityConfig>> = {
  STANDARD: {
    maxViews: null,
    maxViewingDurationSecs: null,
    downloadDisabled: false,
    forwardDisabled: false,
    watermarkRequired: false,
    screenshotWarning: true,
    auditAccess: true,
  },
  HIGH: {
    maxViews: 5,
    maxViewingDurationSecs: 300,
    downloadDisabled: true,
    forwardDisabled: true,
    watermarkRequired: true,
    screenshotWarning: true,
    auditAccess: true,
  },
  MAXIMUM: {
    maxViews: 1,
    maxViewingDurationSecs: 120,
    downloadDisabled: true,
    forwardDisabled: true,
    watermarkRequired: true,
    screenshotWarning: true,
    auditAccess: true,
  },
}

const EXPIRY_OPTIONS = [
  { label: '2 hours', value: 2 },
  { label: '4 hours', value: 4 },
  { label: '6 hours', value: 6 },
  { label: '8 hours', value: 8 },
  { label: '12 hours', value: 12 },
  { label: '24 hours', value: 24 },
  { label: 'Custom', value: 'custom' as const },
]

const VIEW_OPTIONS = [
  { label: '1 view', value: 1 },
  { label: '2 views', value: 2 },
  { label: '3 views', value: 3 },
  { label: '5 views', value: 5 },
  { label: '10 views', value: 10 },
  { label: 'Unlimited', value: null },
]

const DURATION_OPTIONS = [
  { label: '30 seconds', value: 30 },
  { label: '1 minute', value: 60 },
  { label: '2 minutes', value: 120 },
  { label: '5 minutes', value: 300 },
  { label: '10 minutes', value: 600 },
  { label: '15 minutes', value: 900 },
  { label: '30 minutes', value: 1800 },
  { label: 'No limit', value: null },
]

function formatBytes(bytes: number) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`
}

function getFileIcon(type: string) {
  if (type.startsWith('video/')) return <Video size={24} />
  if (type.startsWith('image/')) return <Image size={24} />
  if (type.startsWith('audio/')) return <Music size={24} />
  if (type.includes('pdf') || type.includes('document')) return <FileText size={24} />
  return <File size={24} />
}

type Step = 'select' | 'configure' | 'encrypting' | 'uploading' | 'done' | 'error'

interface RecipientKeys {
  keys: Array<{ user: { id: string; name: string }; key: { fingerprint: string } }>
  missing: Array<{ id: string; name: string }>
}

const shortFingerprint = (hex: string) => (hex.slice(0, 16).match(/.{4}/g) || []).join(' ')

export default function SecureSendModal({ conversationId, currentUserId, onClose, onSent }: Props) {
  const [recipientKeys, setRecipientKeys] = useState<RecipientKeys | null>(null)
  const [keyChanges, setKeyChanges] = useState<Array<{ userId: string; name?: string }>>([])
  useEffect(() => {
    keysApi.forConversation(conversationId).then((r) => setRecipientKeys(r.data)).catch(() => setRecipientKeys(null))
  }, [conversationId])

  const fileInputRef = useRef<HTMLInputElement>(null)
  const abortRef = useRef<AbortController | null>(null)
  const [canResume, setCanResume] = useState(false)
  const [step, setStep] = useState<Step>('select')
  const [selectedFile, setSelectedFile] = useState<File | null>(null)
  const [config, setConfig] = useState<SecurityConfig>({
    preset: 'HIGH',
    expirationHours: 4,
    customExpirationHours: 4,
    maxViews: 5,
    maxViewingDurationSecs: 300,
    downloadDisabled: true,
    forwardDisabled: true,
    watermarkRequired: true,
    screenshotWarning: true,
    auditAccess: true,
  })
  const [progress, setProgress] = useState(0)
  const [progressLabel, setProgressLabel] = useState('')
  const [error, setError] = useState('')

  const applyPreset = (preset: Preset) => {
    setConfig(prev => ({
      ...prev,
      preset,
      ...PRESETS[preset],
      ...(preset === 'MAXIMUM' ? { expirationHours: 4, maxViews: 1 } : {}),
    }))
  }

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    setSelectedFile(file)
    setStep('configure')
  }

  const getExpirationHours = () => {
    if (config.expirationHours === 'custom') return config.customExpirationHours
    return config.expirationHours as number
  }

  const getExpirationDate = () => {
    const h = getExpirationHours()
    const d = new Date(Date.now() + h * 3600 * 1000)
    return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
  }

  const handleSend = async () => {
    if (!selectedFile) return
    setError('')

    try {
      setStep('encrypting')
      setProgressLabel('Preparing…')
      setProgress(2)
      abortRef.current = new AbortController()

      const expirationDate = new Date(Date.now() + getExpirationHours() * 3600 * 1000).toISOString()

      // Encryption, per-recipient key wrapping, upload and message creation all happen in the shared E2EE client.
      // The file key never leaves the browser; only ciphertext and per-recipient wrapped keys are uploaded.
      const msg = await e2eeClient.secureSend({
        userId: currentUserId,
        conversationId,
        // The File is streamed from disk chunk by chunk; it is never read whole into memory.
        file: { name: selectedFile.name, type: selectedFile.type, blob: selectedFile },
        signal: abortRef.current.signal,
        policy: {
          securityPreset: config.preset,
          expirationDate,
          expirationMode: 'AFTER_SEND',
          maxViews: config.maxViews,
          maxViewingDurationSecs: config.maxViewingDurationSecs,
          downloadDisabled: config.downloadDisabled,
          forwardDisabled: config.forwardDisabled,
          watermarkRequired: config.watermarkRequired,
          screenshotWarning: config.screenshotWarning,
          auditAccess: config.auditAccess,
        },
        onProgress: (label, pct) => {
          setProgressLabel(label)
          setProgress(pct)
          setStep(pct >= 10 ? 'uploading' : 'encrypting')
        },
      })

      setStep('done')
      setTimeout(() => onSent(msg), 800)
    } catch (err: unknown) {
      if (err instanceof E2eeError && err.code === 'CANCELLED') setCanResume(true)
      setKeyChanges(err instanceof E2eeError && err.code === 'KEY_CHANGED' ? err.data?.peers ?? [] : [])
      let text = describeError(err)
      if (err instanceof E2eeError && err.code === 'RECIPIENT_KEY_MISSING' && err.detail) text += ` (${err.detail})`
      setError(text)
      setStep('error')
    }
  }

  const SelectStep = () => (
    <div className="secure-send-select">
      <div className="secure-send-drop" onClick={() => fileInputRef.current?.click()} id="file-drop-zone">
        <div className="secure-send-drop-icon">
          <Lock size={40} />
        </div>
        <h3>Select file to send securely</h3>
        <p>File will be encrypted in your browser before upload</p>
        <button type="button" className="btn btn-primary" style={{ marginTop: '1rem' }}>
          <Upload size={16} /> Choose File
        </button>
        <input
          ref={fileInputRef}
          type="file"
          style={{ display: 'none' }}
          onChange={handleFileSelect}
          id="secure-file-input"
        />
      </div>

      <div className="secure-send-notice">
        <AlertTriangle size={14} />
        <span>
          <strong>Browser security notice:</strong> Files are encrypted in your browser (AES-256-GCM, Web Crypto API) and the file key is wrapped separately for each recipient; the server stores only ciphertext and wrapped keys.
          Browser-based encryption cannot prevent screenshots or screen recording by external software.
          Maximum security requires a native mobile application.
        </span>
      </div>
    </div>
  )

  const ConfigureStep = () => (
    <div className="secure-send-configure">
      {/* File preview */}
      <div className="file-preview">
        <div className="file-preview-icon">{getFileIcon(selectedFile!.type)}</div>
        <div className="file-preview-info">
          <span className="file-preview-name">{selectedFile!.name}</span>
          <span className="file-preview-size">{formatBytes(selectedFile!.size)}</span>
        </div>
      </div>

      {/* Recipient keys */}
      {recipientKeys && (
        <div className="config-section">
          <label className="config-label"><Lock size={14} /> Encrypted separately for each person</label>
          {recipientKeys.keys.map(k => (
            <p key={k.user.id} className="config-hint">
              ✓ {k.user.name} — key {shortFingerprint(k.key.fingerprint)}
            </p>
          ))}
          {recipientKeys.missing.map(m => (
            <p key={m.id} className="config-hint" style={{ color: 'var(--danger, #ef4444)' }}>
              ✗ {m.name} has not set up secure messaging yet — you cannot send secure media until they sign in once.
            </p>
          ))}
          <p className="config-hint">
            Compare key fingerprints with the recipient through another channel if you need protection against a malicious server substituting keys.
          </p>
        </div>
      )}

      {/* Preset selector */}
      <div className="config-section">
        <label className="config-label">Security preset</label>
        <div className="preset-buttons">
          {(['STANDARD', 'HIGH', 'MAXIMUM'] as Preset[]).map(p => (
            <button
              key={p}
              className={`preset-btn${config.preset === p ? ' active' : ''} preset-${p.toLowerCase()}`}
              onClick={() => applyPreset(p)}
              id={`preset-${p.toLowerCase()}`}
            >
              {p === 'STANDARD' && <Shield size={14} />}
              {p === 'HIGH' && <Lock size={14} />}
              {p === 'MAXIMUM' && <AlertTriangle size={14} />}
              {p}
            </button>
          ))}
        </div>
      </div>

      {/* Expiration */}
      <div className="config-section">
        <label className="config-label"><Clock size={14} /> Expiration</label>
        <div className="config-chips">
          {EXPIRY_OPTIONS.map(opt => (
            <button
              key={String(opt.value)}
              className={`config-chip${config.expirationHours === opt.value ? ' active' : ''}`}
              onClick={() => setConfig(c => ({ ...c, expirationHours: opt.value }))}
            >
              {opt.label}
            </button>
          ))}
        </div>
        {config.expirationHours === 'custom' && (
          <input
            type="number"
            min={1}
            max={720}
            value={config.customExpirationHours}
            onChange={e => setConfig(c => ({ ...c, customExpirationHours: parseInt(e.target.value) || 1 }))}
            style={{ width: '120px', marginTop: '0.5rem' }}
          />
        )}
        <p className="config-hint">Expires: <strong>{getExpirationDate()}</strong></p>
      </div>

      {/* View limit */}
      <div className="config-section">
        <label className="config-label"><Eye size={14} /> Maximum views</label>
        <div className="config-chips">
          {VIEW_OPTIONS.map(opt => (
            <button
              key={String(opt.value)}
              className={`config-chip${config.maxViews === opt.value ? ' active' : ''}`}
              onClick={() => setConfig(c => ({ ...c, maxViews: opt.value }))}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {/* Viewing duration */}
      <div className="config-section">
        <label className="config-label"><Clock size={14} /> Viewing duration</label>
        <div className="config-chips">
          {DURATION_OPTIONS.map(opt => (
            <button
              key={String(opt.value)}
              className={`config-chip${config.maxViewingDurationSecs === opt.value ? ' active' : ''}`}
              onClick={() => setConfig(c => ({ ...c, maxViewingDurationSecs: opt.value }))}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {/* Toggles */}
      <div className="config-section">
        <label className="config-label">Additional controls</label>
        <div className="config-toggles">
          {([
            { key: 'downloadDisabled', icon: <Download size={14} />, label: 'Disable download' },
            { key: 'forwardDisabled', icon: <Forward size={14} />, label: 'Disable forward' },
            { key: 'watermarkRequired', icon: <Droplets size={14} />, label: 'Dynamic watermark' },
            { key: 'screenshotWarning', icon: <AlertTriangle size={14} />, label: 'Screenshot warning' },
            { key: 'auditAccess', icon: <Shield size={14} />, label: 'Audit access' },
          ] as const).map(({ key, icon, label }) => (
            <label key={key} className="toggle-row">
              <span className="toggle-label">{icon} {label}</span>
              <div
                className={`toggle${(config as any)[key] ? ' on' : ''}`}
                onClick={() => setConfig(c => ({ ...c, [key]: !(c as any)[key] }))}
                role="switch"
                aria-checked={(config as any)[key]}
                tabIndex={0}
                id={`toggle-${key}`}
              />
            </label>
          ))}
        </div>
      </div>
    </div>
  )

  const ProgressStep = () => (
    <div className="secure-send-progress">
      <div className="progress-icon">
        <Lock size={48} className={step === 'encrypting' ? 'pulse' : ''} />
      </div>
      <h3>{step === 'encrypting' ? '🔐 Encrypting…' : '⬆️ Uploading…'}</h3>
      <p className="progress-label">{progressLabel}</p>
      <div className="progress-bar-wrap">
        <div className="progress-bar" style={{ width: `${progress}%` }} />
      </div>
      <p className="progress-pct">{progress}%</p>
      <button type="button" className="btn btn-secondary" onClick={() => abortRef.current?.abort()} id="cancel-upload-btn">Cancel (can be resumed)</button>
      <p className="progress-notice">
        {step === 'encrypting'
          ? 'Encrypting file with AES-256-GCM in your browser — the server never sees the plaintext.'
          : 'Uploading encrypted data over TLS. Your plaintext file never leaves your device.'}
      </p>
    </div>
  )

  const DoneStep = () => (
    <div className="secure-send-done">
      <div className="done-icon">
        <CheckCircle2 size={56} />
      </div>
      <h3>Secure media sent!</h3>
      <p>The recipient can view it through the secure viewer. You can revoke access at any time.</p>
    </div>
  )

  const ErrorStep = () => (
    <div className="secure-send-done error">
      <div className="done-icon error">
        <AlertTriangle size={56} />
      </div>
      <h3>Send failed</h3>
      <p role="alert">{error}</p>
      {keyChanges.length > 0 && (
        <div>
          <p className="config-hint">Compare the new security number with each person (Verify security number in the chat header) before accepting.</p>
          {keyChanges.map(p => (
            <button key={p.userId} className="btn btn-secondary" onClick={async () => {
              await e2eeClient.acceptContactKeyChange(currentUserId, p.userId)
              setKeyChanges(k => k.filter(x => x.userId !== p.userId))
            }}>Accept new key for {p.name ?? 'contact'}</button>
          ))}
        </div>
      )}
      <button className="btn btn-secondary" onClick={() => { setCanResume(false); setStep('configure') }}>{canResume ? 'Back' : 'Try again'}</button>
      <button
        className="btn btn-secondary"
        onClick={async () => {
          // Throw away the interrupted upload (server session + local resume state) instead of resuming it.
          if (selectedFile) await e2eeClient.discardPending({ userId: currentUserId, conversationId, file: { name: selectedFile.name, blob: selectedFile } }).catch(() => {})
          setCanResume(false); setStep('select'); setSelectedFile(null)
        }}
      >Discard interrupted upload</button>
    </div>
  )

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal modal-wide" onClick={e => e.stopPropagation()} id="secure-send-modal">
        <div className="modal-header">
          <div className="modal-header-left">
            <Lock size={18} className="modal-header-icon secure" />
            <h2>🔐 Secure Send</h2>
          </div>
          {step !== 'encrypting' && step !== 'uploading' && (
            <button className="icon-btn" onClick={onClose}><X size={20} /></button>
          )}
        </div>

        <div className="modal-body">
          {step === 'select' && <SelectStep />}
          {step === 'configure' && <ConfigureStep />}
          {(step === 'encrypting' || step === 'uploading') && <ProgressStep />}
          {step === 'done' && <DoneStep />}
          {step === 'error' && <ErrorStep />}
        </div>

        {step === 'configure' && (
          <div className="modal-footer">
            <button className="btn btn-secondary" onClick={() => setStep('select')}>
              Change file
            </button>
            <button
              className="btn btn-secure"
              onClick={handleSend}
              disabled={!!recipientKeys && recipientKeys.missing.length > 0}
              id="secure-send-confirm"
            >
              <Send size={15} />
              Encrypt &amp; Send
            </button>
          </div>
        )}
      </div>
    </div>
  )
}
