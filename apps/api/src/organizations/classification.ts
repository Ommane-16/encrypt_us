/**
 * Information classification -> enforced sharing rules. Enforced on the SERVER at media finalization (download/view limits,
 * external recipients) and at secure-link creation (links allowed, max lifetime, passphrase, view cap).
 * NOTE: the classification is stored with the media but is NOT inside the sender-signed manifest; a malicious server could alter
 * the stored label (it cannot read content or keys). See THREAT_MODEL.md.
 */
export const CLASSIFICATIONS = ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'HIGHLY_CONFIDENTIAL', 'RESTRICTED'] as const
export type Classification = (typeof CLASSIFICATIONS)[number]
export const isClassification = (v: unknown): v is Classification => typeof v === 'string' && (CLASSIFICATIONS as readonly string[]).includes(v)
export const rank = (c: Classification) => CLASSIFICATIONS.indexOf(c)

export interface Rule {
  links: boolean                       // secure (external) links may be created
  maxLinkHours: number | null          // longest allowed link lifetime
  linkPassphrase: boolean              // links must be passphrase protected
  linkMaxViews: number | null          // links must have a view cap <= this
  downloadMustBeDisabled: boolean      // saving a decrypted copy is not offered by policy
  maxViewSecs: number | null           // viewing window must be set and <= this
  externalsAllowed: boolean            // EXTERNAL collaborators may be recipients
}
export const RULES: Record<Classification, Rule> = {
  PUBLIC:              { links: true,  maxLinkHours: null, linkPassphrase: false, linkMaxViews: null, downloadMustBeDisabled: false, maxViewSecs: null, externalsAllowed: true },
  INTERNAL:            { links: true,  maxLinkHours: 168,  linkPassphrase: false, linkMaxViews: null, downloadMustBeDisabled: false, maxViewSecs: null, externalsAllowed: true },
  CONFIDENTIAL:        { links: true,  maxLinkHours: 24,   linkPassphrase: true,  linkMaxViews: null, downloadMustBeDisabled: false, maxViewSecs: null, externalsAllowed: true },
  HIGHLY_CONFIDENTIAL: { links: true,  maxLinkHours: 4,    linkPassphrase: true,  linkMaxViews: 3,    downloadMustBeDisabled: true,  maxViewSecs: 900,  externalsAllowed: false },
  RESTRICTED:          { links: false, maxLinkHours: null, linkPassphrase: false, linkMaxViews: null, downloadMustBeDisabled: true,  maxViewSecs: 300,  externalsAllowed: false },
}

export interface PolicyProblem { code: 'POLICY_VIOLATION'; message: string }
/** Problems with a media access policy (as normalized for AccessPolicy) under a classification; empty = ok. */
export function checkMediaPolicy(c: Classification, p: { downloadDisabled: boolean; maxViewingDurationSecs: number | null }, hasExternalRecipient: boolean): string[] {
  const r = RULES[c], out: string[] = []
  if (r.downloadMustBeDisabled && !p.downloadDisabled) out.push(`${c} requires downloads to be disabled`)
  if (r.maxViewSecs !== null && (p.maxViewingDurationSecs === null || p.maxViewingDurationSecs > r.maxViewSecs)) out.push(`${c} requires a viewing window of at most ${r.maxViewSecs} seconds`)
  if (!r.externalsAllowed && hasExternalRecipient) out.push(`${c} cannot be shared with external collaborators`)
  return out
}
export function checkLink(c: Classification, org: { allowExternalSharing: boolean; maxLinkExpiryHours: number | null; requirePassphraseForLinks: boolean },
  l: { expirationMinutes: number | undefined; maxViews: number | null | undefined; hasPassphrase: boolean }): string[] {
  const r = RULES[c], out: string[] = []
  if (!org.allowExternalSharing) out.push('This organization does not allow sharing outside the organization')
  if (!r.links) { out.push(`${c} media cannot be shared by link`); return out }
  const caps = [r.maxLinkHours, org.maxLinkExpiryHours].filter((x): x is number => x !== null)
  if (caps.length) {
    const cap = Math.min(...caps)
    if (l.expirationMinutes === undefined || l.expirationMinutes > cap * 60) out.push(`Links for this item must expire within ${cap} hours`)
  }
  if ((r.linkPassphrase || org.requirePassphraseForLinks) && !l.hasPassphrase) out.push('A passphrase is required for links to this item')
  if (r.linkMaxViews !== null && (l.maxViews === undefined || l.maxViews === null || l.maxViews > r.linkMaxViews)) out.push(`Links for this item allow at most ${r.linkMaxViews} views`)
  return out
}
