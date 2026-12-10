import { useEffect, useState } from 'react'
import QRCode from 'qrcode'
import { ShieldCheck, AlertTriangle, X } from 'lucide-react'
import { e2eeClient } from '../api'
import { describeError } from '../e2ee/errors'
import type { SafetyInfo } from '../e2ee/client'

/**
 * Out-of-band key verification. The safety number and QR payload are derived from the keys of BOTH people, so if the
 * server ever substituted a key, the two screens would show different numbers. Compare in person or over a channel you trust.
 * (QR scanning with a camera is not implemented: show the QR to the other person or paste the code below.)
 */
export default function VerifyContactModal({ selfId, peerId, peerName, onClose }: { selfId: string; peerId: string; peerName: string; onClose: () => void }) {
  const [info, setInfo] = useState<SafetyInfo | null>(null)
  const [qr, setQr] = useState('')
  const [pasted, setPasted] = useState('')
  const [msg, setMsg] = useState('')
  const [err, setErr] = useState('')

  const load = () => e2eeClient.getSafetyInfo(selfId, peerId)
    .then(async (i) => { setInfo(i); setQr(await QRCode.toDataURL(i.qrPayload, { margin: 1, width: 220 })) })
    .catch((e) => setErr(describeError(e)))
  useEffect(() => { void load() }, [selfId, peerId])  // eslint-disable-line react-hooks/exhaustive-deps

  const confirm = async (payload?: string) => {
    setMsg(''); setErr('')
    try {
      const ok = await e2eeClient.verifyContact(selfId, peerId, payload)
      if (ok) { setMsg(`${peerName} is now marked as verified on this device.`); await load() } else setErr('The code does not match. Do NOT trust this contact until you have compared the numbers again.')
    } catch (e) { setErr(describeError(e)) }
  }

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" aria-labelledby="verify-title" style={{ maxWidth: 480 }} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2 id="verify-title" style={{ display: 'flex', gap: 8, alignItems: 'center' }}><ShieldCheck size={18} /> Verify {peerName}</h2>
          <button className="icon-btn" aria-label="Close" onClick={onClose}><X size={18} /></button>
        </div>
        <div style={{ padding: 16, display: 'grid', gap: 12 }}>
          {!info && !err && <p>Loading…</p>}
          {info?.state === 'CHANGED' && (
            <div role="alert" style={{ border: '1px solid #ef4444', padding: 10, borderRadius: 8 }}>
              <AlertTriangle size={16} /> <strong>{peerName}’s security key has changed</strong> since you last saw it. This is normal if they reinstalled or rotated their key, but it could also mean someone is interfering. Compare the new number with them before accepting.
              <div><button className="btn btn-secondary" onClick={async () => { await e2eeClient.acceptContactKeyChange(selfId, peerId); await load() }}>I checked — accept the new key</button></div>
            </div>
          )}
          {info && (
            <>
              <p>Status: <strong>{info.state === 'VERIFIED' ? 'Verified on this device' : info.state === 'CHANGED' ? 'Key changed — not trusted' : 'Not verified yet'}</strong></p>
              <p style={{ fontFamily: 'monospace', fontSize: 18, letterSpacing: 1, wordSpacing: 6 }} aria-label="Safety number">{info.safetyNumber}</p>
              {qr && <img src={qr} alt="Verification QR code" width={220} height={220} style={{ background: '#fff', borderRadius: 8 }} />}
              <p className="config-hint">Both of you should see exactly the same number and QR code. If you compare in person, show them this screen.</p>
              <button className="btn btn-primary" onClick={() => confirm()} disabled={info.state === 'CHANGED'}>The numbers match — mark verified</button>
              <label>Or paste the code from {peerName}’s QR
                <input value={pasted} onChange={(e) => setPasted(e.target.value)} placeholder="encryptus-verify:v1:…" />
              </label>
              <button className="btn btn-secondary" onClick={() => confirm(pasted)} disabled={!pasted || info.state === 'CHANGED'}>Check pasted code</button>
            </>
          )}
          <div aria-live="polite">{msg && <p>{msg}</p>}{err && <p role="alert">{err}</p>}</div>
        </div>
      </div>
    </div>
  )
}
