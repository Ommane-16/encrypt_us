import { useCallback, useEffect, useState } from 'react'
import QRCode from 'qrcode'
import { X, ShieldCheck, MailCheck, KeyRound } from 'lucide-react'
import { authApi } from '../api'
import { useAuth } from '../AuthContext'

const msgOf = (e: any, fb: string) => { const m = e?.response?.data?.message; return Array.isArray(m) ? m.join(', ') : typeof m === 'string' ? m : fb }

/** Email verification status + TOTP MFA management. Recovery codes are shown ONCE (the server keeps only hashes). */
export default function AccountSecurityModal({ onClose }: { onClose: () => void }) {
  const { user } = useAuth()
  const [status, setStatus] = useState<{ enabled: boolean; pendingSetup: boolean; recoveryCodesLeft: number } | null>(null)
  const [note, setNote] = useState<string | null>(null); const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false)
  const [password, setPassword] = useState(''); const [code, setCode] = useState('')
  const [setup, setSetup] = useState<{ secret: string; otpauthUri: string; qr: string } | null>(null)
  const [codes, setCodes] = useState<string[] | null>(null)

  const refresh = useCallback(async () => { try { setStatus((await authApi.mfaStatus()).data) } catch { setErr('Could not load your security status.') } }, [])
  useEffect(() => { refresh() }, [refresh])
  const run = async (fn: () => Promise<void>) => { setBusy(true); setErr(null); setNote(null); try { await fn() } catch (e) { setErr(msgOf(e, 'That did not work.')) } finally { setBusy(false) } }

  const startSetup = () => run(async () => {
    const d = (await authApi.mfaSetup(password)).data
    setSetup({ ...d, qr: await QRCode.toDataURL(d.otpauthUri, { width: 180, margin: 2 }) }); setPassword(''); await refresh()
  })
  const enable = () => run(async () => { const d = (await authApi.mfaEnable(code)).data; setCodes(d.recoveryCodes); setSetup(null); setCode(''); await refresh() })
  const disable = () => run(async () => { await authApi.mfaDisable(password, code); setPassword(''); setCode(''); setNote('Two-factor authentication is off.'); await refresh() })
  const regen = () => run(async () => { setCodes((await authApi.mfaRecoveryCodes(password, code)).data.recoveryCodes); setPassword(''); setCode(''); await refresh() })
  const resend = () => run(async () => { const d = (await authApi.sendVerification()).data; setNote(d.alreadyVerified ? 'Your email is already verified.' : 'Verification email sent.') })

  return (
    <div className="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="sec-title">
      <div className="modal-content" style={{ maxWidth: '30rem' }}>
        <div className="modal-header"><h2 id="sec-title"><ShieldCheck size={18} /> Account security</h2><button className="icon-btn" onClick={onClose} aria-label="Close"><X size={18} /></button></div>
        <div className="modal-body" style={{ display: 'grid', gap: '1rem' }}>
          {err && <div className="global-error" role="alert">{err}</div>}{note && <div role="status" className="search-note">{note}</div>}

          <section>
            <h3><MailCheck size={16} /> Email address</h3>
            <p>{user?.email} — {user?.isVerified ? <strong>verified</strong> : <>not verified. Verification is required to accept organization invitations. <button className="link-btn" disabled={busy} onClick={resend}>Send verification email</button></>}</p>
          </section>

          <section>
            <h3><KeyRound size={16} /> Two-factor authentication (authenticator app)</h3>
            {!status ? <p role="status">Loading…</p> : codes ? (
              <div>
                <p><strong>Save these recovery codes now.</strong> Each works once if you lose your authenticator. They will not be shown again.</p>
                <pre className="config" aria-label="Recovery codes">{codes.join('\n')}</pre>
                <button className="btn btn-secondary" onClick={() => navigator.clipboard?.writeText(codes.join('\n'))}>Copy</button>{' '}
                <button className="btn btn-primary" onClick={() => setCodes(null)}>I have saved them</button>
              </div>
            ) : setup ? (
              <div style={{ display: 'grid', gap: '.6rem' }}>
                <p>Scan with an authenticator app (or enter the key), then type the 6-digit code.</p>
                <img src={setup.qr} alt="QR code for your authenticator app" width={180} height={180} />
                <code style={{ wordBreak: 'break-all' }}>{setup.secret}</code>
                <input inputMode="numeric" autoComplete="one-time-code" placeholder="123456" aria-label="6-digit code" value={code} onChange={(e) => setCode(e.target.value)} />
                <button className="btn btn-primary" disabled={busy || code.length < 6} onClick={enable}>Turn on two-factor authentication</button>
              </div>
            ) : status.enabled ? (
              <div style={{ display: 'grid', gap: '.6rem' }}>
                <p><strong>On.</strong> {status.recoveryCodesLeft} recovery code{status.recoveryCodesLeft === 1 ? '' : 's'} left.</p>
                <input type="password" autoComplete="current-password" placeholder="Current password" aria-label="Current password" value={password} onChange={(e) => setPassword(e.target.value)} />
                <input inputMode="numeric" autoComplete="one-time-code" placeholder="Current 6-digit code" aria-label="Current 6-digit code" value={code} onChange={(e) => setCode(e.target.value)} />
                <div><button className="btn btn-secondary" disabled={busy || !password || code.length < 6} onClick={regen}>New recovery codes</button>{' '}
                  <button className="btn btn-secondary" disabled={busy || !password || code.length < 6} onClick={disable}>Turn off</button></div>
              </div>
            ) : (
              <div style={{ display: 'grid', gap: '.6rem' }}>
                <p>Off. Adds a second step to sign-in. It does not change how your files and messages are encrypted.</p>
                <input type="password" autoComplete="current-password" placeholder="Confirm your password" aria-label="Confirm your password" value={password} onChange={(e) => setPassword(e.target.value)} />
                <button className="btn btn-primary" disabled={busy || !password} onClick={startSetup}>Set up</button>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  )
}
