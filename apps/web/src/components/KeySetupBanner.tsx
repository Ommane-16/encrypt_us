import { useEffect, useState } from 'react'
import { KeyRound } from 'lucide-react'
import { e2eeClient } from '../api'
import { describeError } from '../e2ee/errors'
import type { IdentityStatus } from '../e2ee/client'

type Mode = 'recover' | 'new' | 'lost'

/**
 * Secure-key setup, upgrade and recovery.
 *  - No key yet: a key bundle is generated in this browser. Only PUBLIC keys and a passphrase-ENCRYPTED backup are sent to the server.
 *  - Key exists but not in this browser: recover from the backup with the recovery passphrase (never silently replaced).
 *  - Legacy key (cannot sign): rotate to a new key; older media stay readable through the backup/local keys.
 * The recovery passphrase cannot be reset: without it the backup is unreadable (stated plainly in the UI).
 */
export default function KeySetupBanner({ userId }: { userId: string }) {
  const [status, setStatus] = useState<IdentityStatus | 'checking' | 'error'>('checking')
  const [mode, setMode] = useState<Mode>('recover')
  const [pass, setPass] = useState('')
  const [pass2, setPass2] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')

  useEffect(() => {
    let alive = true
    e2eeClient.ensureIdentity(userId)
      .then((r) => { if (alive) setStatus(r) })
      .catch((e) => { if (alive) { setStatus('error'); setMessage(describeError(e)) } })
    return () => { alive = false }
  }, [userId])

  if (status === 'checking' || (typeof status === 'object' && status.status === 'READY')) return null

  const run = async (fn: () => Promise<IdentityStatus>) => {
    setBusy(true); setMessage('')
    try { setStatus(await fn()); setPass(''); setPass2(''); setPassword('') } catch (e) { setMessage(describeError(e)) } finally { setBusy(false) }
  }

  const s = typeof status === 'object' ? status.status : 'error'
  const needsNewPassphrase = s === 'SETUP_REQUIRED' || s === 'UPGRADE_REQUIRED' || (s === 'KEY_MISSING_LOCALLY' && mode !== 'recover')
  const mismatch = needsNewPassphrase && pass !== pass2

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (mismatch) { setMessage('The two passphrases do not match.'); return }
    if (s === 'SETUP_REQUIRED') return run(() => e2eeClient.createIdentity(userId, pass))
    if (s === 'KEY_MISSING_LOCALLY' && mode === 'recover') return run(() => e2eeClient.recoverIdentity(userId, pass))
    return run(() => e2eeClient.rotateIdentity(userId, password, pass, { discardOldBackup: mode === 'lost' }))
  }

  return (
    <div className="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="key-setup-title">
      <div className="modal" style={{ maxWidth: 520 }}>
        <div className="modal-header"><h2 id="key-setup-title" style={{ display: 'flex', gap: 8, alignItems: 'center' }}><KeyRound size={18} /> Secure messaging setup</h2></div>
        <form onSubmit={submit} style={{ padding: 16, display: 'grid', gap: 12 }}>
          {status === 'error' ? (
            <p role="alert">{message || 'Setup failed.'}</p>
          ) : (
            <>
              {s === 'SETUP_REQUIRED' && <p>Create a <strong>recovery passphrase</strong>. It encrypts a backup of your secure keys so you can restore them on another browser. <strong>It cannot be reset</strong> — if you lose it, the backup is unreadable.</p>}
              {s === 'UPGRADE_REQUIRED' && <p>Your secure key is from an older version and cannot sign media. Create a new key (your password and a recovery passphrase are needed). Media sent to your old key stays readable.</p>}
              {s === 'KEY_MISSING_LOCALLY' && (
                <>
                  <p>This browser does not hold your secure key. Media sent to you can only be opened after you restore it.</p>
                  <div role="radiogroup" aria-label="How do you want to continue?" style={{ display: 'grid', gap: 6 }}>
                    <label><input type="radio" name="mode" checked={mode === 'recover'} onChange={() => setMode('recover')} /> Restore from my recovery backup</label>
                    <label><input type="radio" name="mode" checked={mode === 'new'} onChange={() => setMode('new')} /> Create a new key (I remember my passphrase; old keys are carried over)</label>
                    <label><input type="radio" name="mode" checked={mode === 'lost'} onChange={() => setMode('lost')} /> I lost my passphrase — start fresh (media sent to my old keys becomes permanently unreadable)</label>
                  </div>
                </>
              )}
              <label>Recovery passphrase{needsNewPassphrase && mode !== 'new' ? ' (12+ characters, new)' : s === 'KEY_MISSING_LOCALLY' && mode === 'new' ? ' (your existing one)' : ''}
                <input type="password" autoComplete="off" value={pass} onChange={(e) => setPass(e.target.value)} required minLength={12} />
              </label>
              {needsNewPassphrase && mode !== 'new' && (
                <label>Repeat passphrase<input type="password" autoComplete="off" value={pass2} onChange={(e) => setPass2(e.target.value)} required minLength={12} /></label>
              )}
              {(s === 'UPGRADE_REQUIRED' || (s === 'KEY_MISSING_LOCALLY' && mode !== 'recover')) && (
                <label>Account password (confirms it is you)
                  <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
                </label>
              )}
              {message && <p role="alert">{message}</p>}
              <button className="btn btn-primary" disabled={busy || !pass}>{busy ? 'Working…' : s === 'SETUP_REQUIRED' ? 'Create keys' : mode === 'recover' && s === 'KEY_MISSING_LOCALLY' ? 'Restore keys' : 'Create new key'}</button>
            </>
          )}
        </form>
      </div>
    </div>
  )
}
