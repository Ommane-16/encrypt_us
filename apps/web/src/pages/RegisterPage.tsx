import { useState } from 'react'
import type { FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../AuthContext'
import { Lock, Mail, User, ShieldCheck, AtSign } from 'lucide-react'

export default function RegisterPage() {
  const { register } = useAuth()
  const [form, setForm] = useState({ email: '', username: '', name: '', password: '', confirmPassword: '' })
  const [error, setError] = useState('')
  const [isLoading, setIsLoading] = useState(false)

  const handleChange = (field: string) => (e: React.ChangeEvent<HTMLInputElement>) => {
    setForm(f => ({ ...f, [field]: e.target.value }))
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    if (form.password !== form.confirmPassword) {
      setError('Passwords do not match.')
      return
    }
    if (form.password.length < 10) {
      setError('Password must be at least 10 characters.')
      return
    }
    setIsLoading(true)
    try {
      await register(form.email, form.username, form.password, form.name)
    } catch (err: any) {
      const msg = err?.response?.data?.message || 'Registration failed.'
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
          <p className="subtitle">Create your secure account</p>
        </div>

        {error && <div className="global-error">{error}</div>}

        <form onSubmit={handleSubmit} autoComplete="on">
          <div className="form-group">
            <label htmlFor="reg-name">Full name</label>
            <div className="input-with-icon">
              <User size={16} className="input-icon" />
              <input
                id="reg-name"
                type="text"
                autoComplete="name"
                required
                placeholder="Alice Johnson"
                value={form.name}
                onChange={handleChange('name')}
              />
            </div>
          </div>

          <div className="form-group">
            <label htmlFor="reg-username">Username</label>
            <div className="input-with-icon">
              <AtSign size={16} className="input-icon" />
              <input
                id="reg-username"
                type="text"
                autoComplete="username"
                required
                placeholder="alice"
                value={form.username}
                onChange={handleChange('username')}
              />
            </div>
          </div>

          <div className="form-group">
            <label htmlFor="reg-email">Email address</label>
            <div className="input-with-icon">
              <Mail size={16} className="input-icon" />
              <input
                id="reg-email"
                type="email"
                autoComplete="email"
                required
                placeholder="alice@example.com"
                value={form.email}
                onChange={handleChange('email')}
              />
            </div>
          </div>

          <div className="form-group">
            <label htmlFor="reg-password">Password</label>
            <div className="input-with-icon">
              <Lock size={16} className="input-icon" />
              <input
                id="reg-password"
                type="password"
                autoComplete="new-password"
                required
                minLength={8}
                placeholder="Minimum 8 characters"
                value={form.password}
                onChange={handleChange('password')}
              />
            </div>
          </div>

          <div className="form-group">
            <label htmlFor="reg-confirm">Confirm password</label>
            <div className="input-with-icon">
              <Lock size={16} className="input-icon" />
              <input
                id="reg-confirm"
                type="password"
                autoComplete="new-password"
                required
                minLength={8}
                placeholder="Repeat password"
                value={form.confirmPassword}
                onChange={handleChange('confirmPassword')}
              />
            </div>
          </div>

          <button
            type="submit"
            className="btn btn-primary btn-full"
            disabled={isLoading}
            id="register-submit"
          >
            {isLoading ? 'Creating account…' : 'Create Secure Account'}
          </button>
        </form>

        <p className="auth-link">
          Already have an account? <Link to="/login">Sign in</Link>
        </p>
      </div>
    </div>
  )
}
