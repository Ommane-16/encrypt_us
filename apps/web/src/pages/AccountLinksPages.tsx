import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { ShieldCheck } from 'lucide-react'
import { authApi } from '../api'

const msgOf = (e: any, fb: string) => { const m = e?.response?.data?.message; return Array.isArray(m) ? m.join(', ') : typeof m === 'string' ? m : fb }
/** Tokens travel in the URL FRAGMENT (never sent to servers/proxies/Referer); strip it from the address bar once read. */
const takeToken = () => { const t = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('token'); if (t) history.replaceState(null, '', window.location.pathname); return t }

function Shell({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="auth-page"><div className="auth-card">
      <div className="auth-brand"><div className="auth-brand-icon"><ShieldCheck size={32} /></div><h1>{title}</h1></div>
      {children}
    </div></div>
  )
}

export function VerifyEmailPage() {
  const [state, setState] = useState<'working' | 'ok' | 'bad'>('working'); const [msg, setMsg] = useState('')
  useEffect(() => {
    const token = takeToken()
    if (!token) { setState('bad'); setMsg('This link is incomplete.'); return }
    authApi.verifyEmail(token).then(() => setState('ok')).catch((e) => { setState('bad'); setMsg(msgOf(e, 'This link is invalid or has expired.')) })
  }, [])
  return (
    <Shell title="Email verification">
      {state === 'working' && <p role="status">Verifying…</p>}
      {state === 'ok' && <p role="status">Your email address is verified. You can now accept organization invitations.</p>}
      {state === 'bad' && <p className="global-error" role="alert">{msg} You can request a new link from <em>Account security</em> after signing in.</p>}
      <p className="auth-footer"><Link to="/">Continue</Link></p>
    </Shell>
  )
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState(''); const [sent, setSent] = useState(false); const [err, setErr] = useState(''); const [busy, setBusy] = useState(false)
  const submit = async (e: FormEvent) => { e.preventDefault(); setBusy(true); setErr(''); try { await authApi.forgotPassword(email); setSent(true) } catch (x) { setErr(msgOf(x, 'Please try again in a moment.')) } finally { setBusy(false) } }
  return (
    <Shell title="Reset your password">
      {sent ? <p role="status">If that address belongs to an account, a reset link is on its way. The link is valid for one hour.</p> : (
        <form onSubmit={submit}>
          {err && <div className="global-error" role="alert">{err}</div>}
          <div className="form-group"><label htmlFor="fp-email">Email address</label><input id="fp-email" type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></div>
          <button className="btn btn-primary btn-full" disabled={busy}>{busy ? 'Sending…' : 'Send reset link'}</button>
        </form>)}
      <p className="auth-footer">Your encrypted files stay protected by your <strong>recovery passphrase</strong>; resetting the account password does not change it.</p>
      <p className="auth-footer"><Link to="/login">Back to sign in</Link></p>
    </Shell>
  )
}

export function ResetPasswordPage() {
  const [token] = useState(() => takeToken()); const [pw, setPw] = useState(''); const [pw2, setPw2] = useState(''); const [err, setErr] = useState(''); const [done, setDone] = useState(false); const [busy, setBusy] = useState(false)
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr('')
    if (pw !== pw2) return setErr('The passwords do not match.')
    setBusy(true); try { await authApi.resetPassword(token!, pw); setDone(true) } catch (x) { setErr(msgOf(x, 'This link is invalid or has expired.')) } finally { setBusy(false) }
  }
  return (
    <Shell title="Choose a new password">
      {!token ? <p className="global-error" role="alert">This link is incomplete. Request a new one.</p> : done ? <p role="status">Your password was changed and all other sessions were signed out. If you use two-factor authentication you will still need it to sign in.</p> : (
        <form onSubmit={submit}>
          {err && <div className="global-error" role="alert">{err}</div>}
          <div className="form-group"><label htmlFor="rp1">New password</label><input id="rp1" type="password" autoComplete="new-password" required minLength={10} value={pw} onChange={(e) => setPw(e.target.value)} /></div>
          <div className="form-group"><label htmlFor="rp2">Repeat new password</label><input id="rp2" type="password" autoComplete="new-password" required value={pw2} onChange={(e) => setPw2(e.target.value)} /></div>
          <button className="btn btn-primary btn-full" disabled={busy}>{busy ? 'Saving…' : 'Change password'}</button>
        </form>)}
      <p className="auth-footer"><Link to="/login">Back to sign in</Link></p>
    </Shell>
  )
}
