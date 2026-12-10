import { useCallback, useEffect, useState } from 'react'
import { X, Building2, UserPlus } from 'lucide-react'
import { orgsApi } from '../api'
import { useAuth } from '../AuthContext'

interface Org { id: string; name: string; role: string; memberCount?: number; settings?: { defaultClassification: string; allowExternalSharing: boolean; maxLinkExpiryHours: number | null; requirePassphraseForLinks: boolean } }
const RANK: Record<string, number> = { OWNER: 5, ADMIN: 4, MANAGER: 3, MEMBER: 2, EXTERNAL: 1 }
const CLASSES = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'HIGHLY_CONFIDENTIAL', 'RESTRICTED']
const msgOf = (e: any, fb: string) => { const m = e?.response?.data?.message; return Array.isArray(m) ? m.join(', ') : typeof m === 'string' ? m : fb }

/** Organizations: membership, invitations, roles, org conversations, policy settings, activity. Every permission is enforced by the server; the UI only hides what a role cannot do. */
export default function OrganizationsModal({ onClose, onConversationCreated }: { onClose: () => void; onConversationCreated: (id: string) => void }) {
  const { user } = useAuth()
  const [orgs, setOrgs] = useState<Org[]>([]); const [mine, setMine] = useState<any[]>([]); const [sel, setSel] = useState<Org | null>(null)
  const [members, setMembers] = useState<any[]>([]); const [invites, setInvites] = useState<any[]>([]); const [activity, setActivity] = useState<any[]>([])
  const [err, setErr] = useState<string | null>(null); const [note, setNote] = useState<string | null>(null); const [busy, setBusy] = useState(false)
  const [newName, setNewName] = useState(''); const [invEmail, setInvEmail] = useState(''); const [invRole, setInvRole] = useState('MEMBER')
  const [convName, setConvName] = useState(''); const [convMembers, setConvMembers] = useState<string[]>([])
  const role = sel?.role ?? 'EXTERNAL'; const atLeast = (r: string) => RANK[role] >= RANK[r]

  const load = useCallback(async () => {
    try { const [o, i] = await Promise.all([orgsApi.list(), orgsApi.myInvitations()]); setOrgs(o.data); setMine(i.data) } catch (e) { setErr(msgOf(e, 'Could not load organizations.')) }
  }, [])
  useEffect(() => { load() }, [load])
  const open = useCallback(async (o: Org) => {
    setErr(null); setNote(null)
    try {
      const d = (await orgsApi.get(o.id)).data; setSel(d)
      setMembers(RANK[d.role] >= RANK.MEMBER ? (await orgsApi.members(o.id)).data : [])
      setInvites(RANK[d.role] >= RANK.MANAGER ? (await orgsApi.invitations(o.id)).data : [])
      setActivity(RANK[d.role] >= RANK.MANAGER ? (await orgsApi.activity(o.id)).data : [])
    } catch (e) { setErr(msgOf(e, 'Could not open the organization.')) }
  }, [])
  const act = async (fn: () => Promise<unknown>, ok: string, after?: () => Promise<void>) => {
    setBusy(true); setErr(null); setNote(null)
    try { await fn(); setNote(ok); await load(); if (after) await after() } catch (e) { setErr(msgOf(e, 'That did not work.')) } finally { setBusy(false) }
  }
  const grantable = role === 'OWNER' ? ['ADMIN', 'MANAGER', 'MEMBER', 'EXTERNAL'] : role === 'ADMIN' ? ['MANAGER', 'MEMBER', 'EXTERNAL'] : ['MEMBER', 'EXTERNAL']

  return (
    <div className="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="org-title">
      <div className="modal-content" style={{ maxWidth: '44rem', maxHeight: '90vh', overflow: 'auto' }}>
        <div className="modal-header"><h2 id="org-title"><Building2 size={18} /> Organizations</h2><button className="icon-btn" onClick={onClose} aria-label="Close"><X size={18} /></button></div>
        <div className="modal-body" style={{ display: 'grid', gap: '1rem' }}>
          {err && <div className="global-error" role="alert">{err}</div>}{note && <div role="status" className="search-note">{note}</div>}

          {mine.length > 0 && <section aria-label="Invitations"><h3>Invitations for you</h3>
            {mine.map((i) => <div key={i.id} className="row">{i.organizationName} as <strong>{i.role}</strong>
              <button className="btn btn-primary" disabled={busy} onClick={() => act(() => orgsApi.respond(i.id, true), 'Joined.')}>Accept</button>
              <button className="btn btn-secondary" disabled={busy} onClick={() => act(() => orgsApi.respond(i.id, false), 'Declined.')}>Decline</button></div>)}
            {!user?.isVerified && <p className="muted small">Accepting requires a verified email address (Account security).</p>}</section>}

          {!sel && <>
            <section aria-label="Your organizations"><h3>Your organizations</h3>
              {orgs.length === 0 ? <p className="muted">You are not in an organization yet.</p> : orgs.map((o) => <div key={o.id} className="row"><button className="link-btn" onClick={() => open(o)}>{o.name}</button><span className="muted small">{o.role}</span></div>)}</section>
            <form className="row" onSubmit={(e) => { e.preventDefault(); act(() => orgsApi.create(newName), 'Organization created.', async () => setNewName('')) }}>
              <input value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="New organization name" aria-label="New organization name" required minLength={2} maxLength={80} />
              <button className="btn btn-primary" disabled={busy}>Create</button></form>
          </>}

          {sel && <>
            <div className="row"><button className="link-btn" onClick={() => { setSel(null); load() }}>← All organizations</button><strong>{sel.name}</strong><span className="muted small">you are {sel.role}</span></div>

            {atLeast('MEMBER') && <section aria-label="Organization conversation"><h3>New organization conversation</h3>
              <form style={{ display: 'grid', gap: '.5rem' }} onSubmit={(e) => { e.preventDefault(); act(async () => { const c = (await orgsApi.createConversation(sel.id, convName, convMembers)).data; onConversationCreated(c.id) }, 'Conversation created.', async () => { setConvName(''); setConvMembers([]) }) }}>
                <input value={convName} onChange={(e) => setConvName(e.target.value)} placeholder="Conversation name" aria-label="Conversation name" required maxLength={80} />
                <fieldset style={{ border: 0, padding: 0 }}><legend className="muted small">Members</legend>
                  {members.filter((m) => m.userId !== user?.id).map((m) => <label key={m.userId} style={{ display: 'block' }}><input type="checkbox" checked={convMembers.includes(m.userId)} onChange={(e) => setConvMembers(e.target.checked ? [...convMembers, m.userId] : convMembers.filter((x) => x !== m.userId))} /> {m.name} <span className="muted small">({m.role})</span></label>)}</fieldset>
                <button className="btn btn-primary" disabled={busy}>Create conversation</button></form></section>}

            {atLeast('MEMBER') && <section aria-label="Members"><h3>Members ({members.length})</h3>
              <div className="scroll"><table><thead><tr><th>Name</th><th>Role</th><th /></tr></thead><tbody>
                {members.map((m) => <tr key={m.userId}><td>{m.name}<br /><span className="muted small">{m.email}</span></td>
                  <td>{atLeast('MANAGER') && m.userId !== user?.id && RANK[m.role] < RANK[role] ? <select value={m.role} aria-label={`Role of ${m.name}`} onChange={(e) => act(() => orgsApi.setRole(sel.id, m.userId, e.target.value), 'Role updated.', () => open(sel))}>{[m.role, ...grantable.filter((r) => r !== m.role)].map((r) => <option key={r}>{r}</option>)}</select> : m.role}</td>
                  <td>{(m.userId === user?.id || (atLeast('MANAGER') && RANK[m.role] < RANK[role])) && <button className="btn btn-secondary" disabled={busy} onClick={() => confirm(m.userId === user?.id ? 'Leave this organization?' : `Remove ${m.name}? They lose access to organization conversations and files.`) && act(() => orgsApi.removeMember(sel.id, m.userId), 'Done.', async () => { if (m.userId === user?.id) setSel(null); else await open(sel) })}>{m.userId === user?.id ? 'Leave' : 'Remove'}</button>}</td></tr>)}
              </tbody></table></div></section>}

            {atLeast('MANAGER') && <section aria-label="Invitations"><h3><UserPlus size={16} /> Invite</h3>
              <form className="row" onSubmit={(e) => { e.preventDefault(); act(() => orgsApi.invite(sel.id, invEmail, invRole), 'Invitation sent.', async () => { setInvEmail(''); await open(sel) }) }}>
                <input type="email" required value={invEmail} onChange={(e) => setInvEmail(e.target.value)} placeholder="Email address" aria-label="Invitee email" />
                <select value={invRole} onChange={(e) => setInvRole(e.target.value)} aria-label="Role">{grantable.map((r) => <option key={r}>{r}</option>)}</select>
                <button className="btn btn-primary" disabled={busy}>Invite</button></form>
              {invites.filter((i) => i.status === 'PENDING').map((i) => <div key={i.id} className="row">{i.email} · {i.role} <span className="muted small">pending</span><button className="btn btn-secondary" disabled={busy} onClick={() => act(() => orgsApi.revokeInvitation(sel.id, i.id), 'Invitation revoked.', () => open(sel))}>Revoke</button></div>)}</section>}

            {atLeast('ADMIN') && sel.settings && <section aria-label="Sharing policy"><h3>Sharing policy</h3>
              <label className="row">Default classification
                <select value={sel.settings.defaultClassification} onChange={(e) => act(() => orgsApi.update(sel.id, { settings: { defaultClassification: e.target.value } }), 'Saved.', () => open(sel))}>{CLASSES.map((c) => <option key={c}>{c}</option>)}</select></label>
              <label className="row"><input type="checkbox" checked={sel.settings.allowExternalSharing} onChange={(e) => act(() => orgsApi.update(sel.id, { settings: { allowExternalSharing: e.target.checked } }), 'Saved.', () => open(sel))} /> Allow external collaborators and secure links</label>
              <label className="row"><input type="checkbox" checked={sel.settings.requirePassphraseForLinks} onChange={(e) => act(() => orgsApi.update(sel.id, { settings: { requirePassphraseForLinks: e.target.checked } }), 'Saved.', () => open(sel))} /> Require a passphrase on every link</label>
              <p className="muted small">Classification rules (links, expiry, view caps, downloads, external recipients) are enforced by the server when files are sent and links are created.</p></section>}

            {atLeast('MANAGER') && <section aria-label="Activity"><h3>Recent activity</h3>
              {activity.length === 0 ? <p className="muted">No activity yet.</p> : <ul style={{ margin: 0, paddingLeft: '1.1rem' }}>{activity.slice(0, 30).map((a) => <li key={a.seq}><code>{a.eventType}</code> <span className="muted small">{new Date(a.timestamp).toLocaleString()} — {a.detail}</span></li>)}</ul>}</section>}
          </>}
        </div>
      </div>
    </div>
  )
}
