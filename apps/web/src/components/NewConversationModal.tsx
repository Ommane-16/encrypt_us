import { useState, useEffect } from 'react'
import { X, Search, User, Users, Plus } from 'lucide-react'
import { usersApi, conversationsApi } from '../api'
import { useAuth } from '../AuthContext'

interface UserResult {
  id: string
  name: string
  username: string
  email: string
  avatarUrl?: string
  isOnline?: boolean
}

interface Props {
  onClose: () => void
  onCreated: (conv: any) => void
}

export default function NewConversationModal({ onClose, onCreated }: Props) {
  const { user } = useAuth()
  const [tab, setTab] = useState<'direct' | 'group'>('direct')
  const [query, setQuery] = useState('')
  const [results, setResults] = useState<UserResult[]>([])
  const [selected, setSelected] = useState<UserResult[]>([])
  const [groupName, setGroupName] = useState('')
  const [isSearching, setIsSearching] = useState(false)
  const [isCreating, setIsCreating] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!query.trim()) {
      setResults([])
      return
    }
    const timer = setTimeout(async () => {
      setIsSearching(true)
      try {
        const res = await usersApi.search(query)
        // Filter out current user
        setResults(res.data.filter((u: UserResult) => u.id !== user?.id))
      } catch {
        setResults([])
      } finally {
        setIsSearching(false)
      }
    }, 300)
    return () => clearTimeout(timer)
  }, [query, user?.id])

  const toggleUser = (u: UserResult) => {
    setSelected(prev => {
      const exists = prev.find(s => s.id === u.id)
      if (exists) return prev.filter(s => s.id !== u.id)
      if (tab === 'direct') return [u] // only one for direct
      return [...prev, u]
    })
  }

  const handleCreate = async () => {
    if (selected.length === 0) {
      setError('Select at least one person.')
      return
    }
    if (tab === 'group' && !groupName.trim()) {
      setError('Enter a group name.')
      return
    }
    setError('')
    setIsCreating(true)
    try {
      const type = tab === 'direct' ? 'DIRECT' : 'GROUP'
      const res = await conversationsApi.create({
        type,
        name: tab === 'group' ? groupName.trim() : undefined,
        memberIds: selected.map(u => u.id),
      })
      onCreated(res.data)
    } catch (err: any) {
      setError(err?.response?.data?.message || 'Failed to create conversation.')
    } finally {
      setIsCreating(false)
    }
  }

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" onClick={e => e.stopPropagation()} id="new-conv-modal">
        <div className="modal-header">
          <h2>New Conversation</h2>
          <button className="icon-btn" onClick={onClose} id="close-new-conv"><X size={20} /></button>
        </div>

        <div className="tab-bar">
          <button
            className={`tab-btn${tab === 'direct' ? ' active' : ''}`}
            onClick={() => { setTab('direct'); setSelected([]) }}
          >
            <User size={15} /> Direct
          </button>
          <button
            className={`tab-btn${tab === 'group' ? ' active' : ''}`}
            onClick={() => { setTab('group'); setSelected([]) }}
          >
            <Users size={15} /> Group
          </button>
        </div>

        {tab === 'group' && (
          <div className="form-group" style={{ padding: '0 var(--space-xl)' }}>
            <input
              type="text"
              placeholder="Group name…"
              value={groupName}
              onChange={e => setGroupName(e.target.value)}
              style={{ width: '100%' }}
              id="group-name-input"
            />
          </div>
        )}

        {selected.length > 0 && (
          <div className="selected-users">
            {selected.map(u => (
              <span key={u.id} className="selected-chip">
                {u.name}
                <button onClick={() => toggleUser(u)}><X size={12} /></button>
              </span>
            ))}
          </div>
        )}

        <div className="modal-search">
          <Search size={14} className="search-icon" />
          <input
            type="search"
            placeholder="Search by name or username…"
            value={query}
            onChange={e => setQuery(e.target.value)}
            id="user-search-input"
            autoFocus
          />
        </div>

        <div className="modal-results">
          {isSearching ? (
            <div className="modal-loading">Searching…</div>
          ) : results.length === 0 && query.trim() ? (
            <div className="modal-loading">No users found</div>
          ) : results.length === 0 ? (
            <div className="modal-loading">Type to search for users</div>
          ) : (
            results.map(u => {
              const isSelected = !!selected.find(s => s.id === u.id)
              return (
                <button
                  key={u.id}
                  className={`user-result${isSelected ? ' selected' : ''}`}
                  onClick={() => toggleUser(u)}
                  id={`user-result-${u.id}`}
                >
                  <div className="conversation-avatar small">
                    {u.name.charAt(0).toUpperCase()}
                    {u.isOnline && <span className="online-indicator" />}
                  </div>
                  <div className="user-result-info">
                    <span className="user-result-name">{u.name}</span>
                    <span className="user-result-username">@{u.username}</span>
                  </div>
                  {isSelected && <div className="user-result-check">✓</div>}
                </button>
              )
            })
          )}
        </div>

        {error && <div className="global-error" style={{ margin: '0 var(--space-xl)' }}>{error}</div>}

        <div className="modal-footer">
          <button className="btn btn-secondary" onClick={onClose}>Cancel</button>
          <button
            className="btn btn-primary"
            onClick={handleCreate}
            disabled={isCreating || selected.length === 0}
            id="create-conv-btn"
          >
            <Plus size={15} />
            {isCreating ? 'Creating…' : tab === 'direct' ? 'Open Chat' : 'Create Group'}
          </button>
        </div>
      </div>
    </div>
  )
}
