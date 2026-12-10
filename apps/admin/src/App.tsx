import { useCallback, useEffect, useState } from 'react'
import { api, ApiError, fmtBytes, fmtDate, setCsrf } from './api'

type Tab = 'overview' | 'users' | 'orgs' | 'security' | 'audit' | 'system'
const TABS: Array<[Tab, string]> = [['overview', 'Overview'], ['users', 'Users'], ['orgs', 'Organizations'], ['security', 'Security events'], ['audit', 'Audit log'], ['system', 'System']]

function useLoad<T>(path: string | null, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null); const [error, setError] = useState<string | null>(null); const [loading, setLoading] = useState(false)
  const reload = useCallback(async () => {
    if (!path) return; setLoading(true); setError(null)
    try { setData(await api<T>(path)) } catch (e) { setError(e instanceof ApiError ? e.message : 'Request failed') } finally { setLoading(false) }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, ...deps])
  useEffect(() => { reload() }, [reload])
  return { data, error, loading, reload }
}
const State = ({ loading, error, empty }: { loading: boolean; error: string | null; empty?: boolean }) =>
  error ? <p className="err" role="alert">{error}</p> : loading ? <p className="muted" role="status">Loading…</p> : empty ? <p className="muted">Nothing to show.</p> : null

// ───────────────────────── Login ─────────────────────────
function Login({ onDone }: { onDone: () => void }) {
  const [email, setEmail] = useState(''); const [password, setPassword] = useState(''); const [code, setCode] = useState('')
  const [mfaToken, setMfaToken] = useState<string | null>(null); const [err, setErr] = useState<string | null>(null); const [busy, setBusy] = useState(false)
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null)
    try {
      const r = mfaToken ? await api('/auth/mfa/verify', { method: 'POST', body: { mfaToken, code: code.replace(/\s/g, ''), ...(code.includes('-') ? { code: undefined, recoveryCode: code.trim() } : {}) } })
                         : await api('/auth/login', { method: 'POST', body: { email, password } })
      if (r.mfaRequired) { setMfaToken(r.mfaToken); return }
      setCsrf(r.csrfToken); onDone()
    } catch (e) { setErr(e instanceof ApiError ? (e.status === 429 ? 'Too many attempts. Try again later.' : e.message) : 'Network error') } finally { setBusy(false) }
  }
  return (
    <main className="login">
      <form onSubmit={submit} aria-labelledby="t">
        <h1 id="t">🛡 EncryptUs Admin</h1>
        {!mfaToken ? (<>
          <label>Email<input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus /></label>
          <label>Password<input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></label>
        </>) : (
          <label>Authenticator code or recovery code<input inputMode="numeric" autoComplete="one-time-code" value={code} onChange={(e) => setCode(e.target.value)} required autoFocus /></label>
        )}
        {err && <p className="err" role="alert">{err}</p>}
        <button disabled={busy}>{busy ? 'Signing in…' : mfaToken ? 'Verify' : 'Sign in'}</button>
        <p className="muted small">Administrator accounts only. Administrators cannot see message text, file contents or encryption keys.</p>
      </form>
    </main>
  )
}

// ───────────────────────── Overview ─────────────────────────
function Overview() {
  const { data: o, error, loading } = useLoad<any>('/admin/overview')
  if (!o) return <State loading={loading} error={error} />
  const cards: Array<[string, string, string?]> = [
    ['Users', `${o.users.total}`, `${o.users.active} active · ${o.users.admins} admin`], ['Organizations', `${o.organizations}`], ['Conversations', `${o.conversations}`],
    ['Files stored', `${o.media}`, fmtBytes(o.storage.storedCiphertextBytes) + ' ciphertext'], ['Uploads in progress', `${o.openUploads}`, fmtBytes(o.storage.inFlightCiphertextBytes) + ' in flight'],
    ['Active sessions', `${o.activeSessions}`], ['Audit events', `${o.audit.events}`, `head #${o.audit.headSeq ?? '—'}`],
  ]
  return <section aria-label="Overview"><div className="cards">{cards.map(([k, v, s]) => <div className="card" key={k}><span className="muted">{k}</span><strong>{v}</strong>{s && <span className="muted small">{s}</span>}</div>)}</div></section>
}

// ───────────────────────── Users ─────────────────────────
function Users() {
  const [search, setSearch] = useState(''); const [q, setQ] = useState(''); const [cursor, setCursor] = useState<string | null>(null); const [stack, setStack] = useState<Array<string | null>>([])
  const [msg, setMsg] = useState<string | null>(null); const [busy, setBusy] = useState<string | null>(null)
  const path = `/admin/users?limit=25${q ? `&search=${encodeURIComponent(q)}` : ''}${cursor ? `&cursor=${cursor}` : ''}`
  const { data, error, loading, reload } = useLoad<any>(path)
  const act = async (id: string, fn: () => Promise<any>, ok: string) => {
    setBusy(id); setMsg(null)
    try { await fn(); setMsg(ok); await reload() } catch (e) { setMsg(e instanceof ApiError ? e.message : 'Action failed') } finally { setBusy(null) }
  }
  const status = (u: any) => (!u.isActive ? <span className="pill bad">Suspended</span> : u.lockedUntil && new Date(u.lockedUntil) > new Date() ? <span className="pill warn">Locked</span> : <span className="pill ok">Active</span>)
  return (
    <section aria-label="Users">
      <form className="row" role="search" onSubmit={(e) => { e.preventDefault(); setQ(search); setCursor(null); setStack([]) }}>
        <input type="search" placeholder="Search name, username or email" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search users" />
        <button>Search</button>
      </form>
      {msg && <p role="status" className="note">{msg}</p>}
      <State loading={loading} error={error} empty={data && !data.users.length} />
      {data?.users.length > 0 && (
        <div className="scroll"><table>
          <thead><tr><th>User</th><th>Status</th><th>Role</th><th>Verified</th><th>Storage</th><th>Last seen</th><th>Actions</th></tr></thead>
          <tbody>{data.users.map((u: any) => (
            <tr key={u.id}>
              <td><strong>{u.name}</strong><br /><span className="muted small">@{u.username} · {u.email}</span></td><td>{status(u)}</td><td>{u.role}</td><td>{u.isVerified ? 'Yes' : 'No'}</td>
              <td>{fmtBytes(u.storageBytes)} <span className="muted small">({u.files} files)</span></td><td>{fmtDate(u.lastSeenAt)}</td>
              <td className="actions">
                <button disabled={busy === u.id} onClick={() => confirm(`${u.isActive ? 'Suspend' : 'Reactivate'} ${u.username}?`) && act(u.id, () => api(`/admin/users/${u.id}/status`, { method: 'PATCH', body: { isActive: !u.isActive } }), `${u.username} ${u.isActive ? 'suspended (all sessions revoked)' : 'reactivated'}`)}>{u.isActive ? 'Suspend' : 'Reactivate'}</button>
                <button disabled={busy === u.id} onClick={() => confirm(`Sign ${u.username} out everywhere?`) && act(u.id, () => api(`/admin/users/${u.id}/revoke-sessions`, { method: 'POST' }), `Sessions revoked for ${u.username}`)}>Revoke sessions</button>
              </td>
            </tr>))}</tbody>
        </table></div>)}
      <div className="row">
        <button disabled={!stack.length} onClick={() => { const s = [...stack]; setCursor(s.pop() ?? null); setStack(s) }}>← Newer</button>
        <button disabled={!data?.nextCursor} onClick={() => { setStack([...stack, cursor]); setCursor(data.nextCursor) }}>Older →</button>
      </div>
    </section>
  )
}

// ───────────────────────── Organizations ─────────────────────────
function Orgs() {
  const { data, error, loading } = useLoad<any>('/admin/organizations?limit=100')
  return (<section aria-label="Organizations"><State loading={loading} error={error} empty={data && !data.organizations.length} />
    {data?.organizations.length > 0 && <div className="scroll"><table><thead><tr><th>Name</th><th>Members</th><th>Created</th><th>Id</th></tr></thead>
      <tbody>{data.organizations.map((o: any) => <tr key={o.id}><td><strong>{o.name}</strong></td><td>{o.members}</td><td>{fmtDate(o.createdAt)}</td><td className="muted small">{o.id}</td></tr>)}</tbody></table></div>}
    <p className="muted small">Organization content (conversations, files) is end-to-end encrypted or access-controlled by the organization and is not shown here.</p></section>)
}

// ───────────────────────── Events ─────────────────────────
function EventTable({ events }: { events: any[] }) {
  return <div className="scroll"><table><thead><tr><th>#</th><th>Time</th><th>Event</th><th>User</th><th>IP</th><th>Detail</th></tr></thead>
    <tbody>{events.map((e) => <tr key={`${e.seq}-${e.timestamp}`}><td>{e.seq ?? '—'}</td><td>{fmtDate(e.timestamp)}</td><td><code>{e.eventType}</code></td><td className="muted small">{e.userId ?? '—'}</td><td>{e.ipAddress ?? '—'}</td><td className="muted small">{e.reason ?? ''}</td></tr>)}</tbody></table></div>
}
function Security() {
  const { data, error, loading, reload } = useLoad<any>('/admin/security-events?limit=200')
  return (<section aria-label="Security events"><div className="row"><button onClick={reload}>Refresh</button></div>
    <State loading={loading} error={error} empty={data && !data.events.length} />{data?.events.length > 0 && <EventTable events={data.events} />}</section>)
}
function Audit() {
  const [type, setType] = useState(''); const [applied, setApplied] = useState(''); const [verify, setVerify] = useState<any>(null); const [vErr, setVErr] = useState<string | null>(null); const [vBusy, setVBusy] = useState(false)
  const { data, error, loading, reload } = useLoad<any>(`/admin/audit?limit=200${applied ? `&type=${encodeURIComponent(applied)}` : ''}`)
  const runVerify = async () => { setVBusy(true); setVErr(null); try { setVerify(await api('/admin/audit/verify', { method: 'POST' })); reload() } catch (e) { setVErr(e instanceof ApiError ? e.message : 'Verification failed') } finally { setVBusy(false) } }
  return (<section aria-label="Audit log">
    <div className="row">
      <form className="row" onSubmit={(e) => { e.preventDefault(); setApplied(type.trim().toUpperCase()) }}><input placeholder="Filter by event type, e.g. MEDIA_UPLOADED" value={type} onChange={(e) => setType(e.target.value)} aria-label="Event type filter" /><button>Filter</button></form>
      <button onClick={runVerify} disabled={vBusy}>{vBusy ? 'Verifying…' : 'Verify hash chain'}</button>
    </div>
    {vErr && <p className="err" role="alert">{vErr}</p>}
    {verify && <p role="status" className={verify.ok ? 'note ok-note' : 'err'}>{verify.ok ? `Chain intact: ${verify.events} events verified.` : `CHAIN BROKEN at event #${verify.badSeq}.`} <span className="muted small">Scope: {verify.scope}. A database administrator who rewrites the whole chain is only detectable with externally stored checkpoints.</span></p>}
    <State loading={loading} error={error} empty={data && !data.events.length} />{data?.events.length > 0 && <EventTable events={data.events} />}</section>)
}

// ───────────────────────── System ─────────────────────────
function System() {
  const h = useLoad<any>('/admin/health'); const c = useLoad<any>('/admin/config')
  return (<section aria-label="System">
    <h2>Health</h2><State loading={h.loading} error={h.error} />
    {h.data && <div className="cards"><div className="card"><span className="muted">Database</span><strong>{h.data.database.ok ? 'OK' : 'DOWN'}</strong><span className="muted small">{h.data.database.latencyMs} ms</span></div>
      <div className="card"><span className="muted">Uptime</span><strong>{Math.round(h.data.uptimeSeconds / 60)} min</strong></div><div className="card"><span className="muted">API memory</span><strong>{h.data.memoryRssMiB} MiB</strong></div></div>}
    <div className="row"><button onClick={h.reload}>Re-check</button></div>
    <h2>Effective configuration</h2><State loading={c.loading} error={c.error} />
    {c.data && <><p className="muted small">{c.data.note}</p><pre className="config">{JSON.stringify({ ...c.data, note: undefined }, null, 2)}</pre></>}
  </section>)
}

// ───────────────────────── Shell ─────────────────────────
export default function App() {
  const [state, setState] = useState<'loading' | 'anon' | 'admin' | 'denied'>('loading'); const [tab, setTab] = useState<Tab>('overview'); const [me, setMe] = useState<any>(null)
  const boot = useCallback(async () => {
    try {
      const s = await api('/auth/session'); setCsrf(s.csrfToken); setMe(s.user)
      try { await api('/admin/health'); setState('admin') } catch (e) { setState(e instanceof ApiError && e.status === 403 ? 'denied' : 'anon') } // role is decided by the SERVER
    } catch { setState('anon') }
  }, [])
  useEffect(() => { boot() }, [boot])
  const logout = async () => { try { await api('/auth/logout', { method: 'POST' }) } catch { /* already gone */ } setCsrf(null); setMe(null); setState('anon') }

  if (state === 'loading') return <p className="muted center" role="status">Loading…</p>
  if (state === 'anon') return <Login onDone={boot} />
  if (state === 'denied') return <main className="login"><div className="panel"><h1>Access denied</h1><p>{me?.email} is not an administrator.</p><button onClick={logout}>Sign out</button></div></main>
  return (
    <div className="shell">
      <header><strong>🛡 EncryptUs Admin</strong><span className="muted small">{me?.email}</span><button onClick={logout}>Sign out</button></header>
      <nav aria-label="Sections">{TABS.map(([k, l]) => <button key={k} className={tab === k ? 'active' : ''} aria-current={tab === k ? 'page' : undefined} onClick={() => setTab(k)}>{l}</button>)}</nav>
      <main>
        <h1>{TABS.find(([k]) => k === tab)![1]}</h1>
        {tab === 'overview' && <Overview />}{tab === 'users' && <Users />}{tab === 'orgs' && <Orgs />}{tab === 'security' && <Security />}{tab === 'audit' && <Audit />}{tab === 'system' && <System />}
      </main>
    </div>
  )
}
