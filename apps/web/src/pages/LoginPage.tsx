import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../AuthContext'
import { Lock, Mail, ShieldCheck } from 'lucide-react'

export default function LoginPage() {
  const { login, completeMfa } = useAuth()
  const [mfaToken, setMfaToken] = useState<string | null>(null)
  const [secondFactor, setSecondFactor] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [isLoading, setIsLoading] = useState(false)

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    setIsLoading(true)
    try {
      if (mfaToken) {
        const v = secondFactor.trim()
        await completeMfa(mfaToken, v.includes('-') ? { recoveryCode: v } : { code: v.replace(/\s/g, '') })
      } else {
        const r = await login(email, password)
        if (r.mfaToken) setMfaToken(r.mfaToken)
      }
    } catch (err: any) {
      const msg = err?.response?.status === 429 ? 'Too many attempts. Please wait and try again.' : err?.response?.data?.message || (mfaToken ? 'That code was not accepted.' : 'Login failed. Please check your credentials.')
      setError(Array.isArray(msg) ? msg.join(', ') : msg)
    } finally {
      setIsLoading(false)
    }
  }

  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="auth-brand">
          <div className="auth-brand-icon">
            <ShieldCheck size={32} />
          </div>
          <h1>EncryptUs</h1>
          <p className="subtitle">Secure message &amp; media sharing</p>
        </div>

        {error && <div className="global-error">{error}</div>}

        <form onSubmit={handleSubmit} autoComplete="on">
          {mfaToken ? (
            <div className="form-group">
              <label htmlFor="login-mfa">Authenticator code or recovery code</label>
              <div className="input-with-icon">
                <ShieldCheck size={16} className="input-icon" />
                <input id="login-mfa" inputMode="numeric" autoComplete="one-time-code" required autoFocus placeholder="123456  or  xxxxx-xxxxx" value={secondFactor} onChange={e => setSecondFactor(e.target.value)} />
              </div>
              <button type="button" className="link-btn" onClick={() => { setMfaToken(null); setSecondFactor(''); setError('') }}>Back</button>
            </div>
          ) : (
            <>
          <div className="form-group">
            <label htmlFor="login-email">Email address</label>
            <div className="input-with-icon">
              <Mail size={16} className="input-icon" />
              <input
                id="login-email"
                type="email"
                autoComplete="email"
                required
                placeholder="alice@example.test"
                value={email}
                onChange={e => setEmail(e.target.value)}
              />
            </div>
          </div>

          <div className="form-group">
            <label htmlFor="login-password">Password</label>
            <div className="input-with-icon">
              <Lock size={16} className="input-icon" />
              <input
                id="login-password"
                type="password"
                autoComplete="current-password"
                required
                placeholder="••••••••"
                value={password}
                onChange={e => setPassword(e.target.value)}
              />
            </div>
          </div>

            </>
          )}

          <button
            type="submit"
            className="btn btn-primary btn-full"
            disabled={isLoading}
            id="login-submit"
          >
            {isLoading ? 'Signing in…' : 'Sign In Securely'}
          </button>
        </form>
        {!mfaToken && <p className="auth-footer"><Link to="/forgot-password">Forgot your password?</Link></p>}

        {/* Development accounts exist only in dev builds; the production bundle contains neither the hint nor the password. */}
        {import.meta.env.DEV && (
          <>
          <div className="auth-divider">
            <span>Development accounts</span>
          </div>

          <div className="demo-accounts">
            <p className="demo-label">⚠️ Dev-only — password: <code>password123</code></p>
            <div className="demo-buttons">
              {['alice@example.test', 'bob@example.test', 'charlie@example.test'].map(acc => (
                <button
                  key={acc}
                  type="button"
                  className="demo-btn"
                  onClick={() => { setEmail(acc); setPassword('password123') }}
                >
                  {acc.split('@')[0]}
                </button>
              ))}
            </div>
          </div>
          </>
        )}

        <p className="auth-link">
          Don't have an account? <Link to="/register">Create account</Link>
        </p>
      </div>
    </div>
  )
}
