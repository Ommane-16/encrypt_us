export type E2eeErrorCode =
  | 'NOT_LOGGED_IN'
  | 'SENDER_KEY_MISSING'        // no usable private key in THIS browser
  | 'RECIPIENT_KEY_MISSING'     // a recipient has not registered a key yet
  | 'RECIPIENT_KEY_REVOKED'     // server refused: recipient key rotated/revoked since we looked
  | 'ENVELOPE_MISSING'
  | 'ENVELOPE_INVALID'
  | 'WRONG_PRIVATE_KEY'
  | 'UNSUPPORTED_VERSION'
  | 'INVALID_MEDIA_CONTEXT'
  | 'UPLOAD_INCOMPLETE'
  | 'DOWNLOAD_INCOMPLETE'
  | 'INTEGRITY_FAILED'          // chunk authentication / truncation / reorder / wrong context
  | 'ACCESS_REVOKED'
  | 'ACCESS_EXPIRED'
  | 'VIEW_LIMIT'
  | 'SESSION_EXPIRED'
  | 'KEY_CHANGED'             // a contact's key differs from the one pinned on this device
  | 'KEY_UPGRADE_REQUIRED'     // our key predates sender signing
  | 'SIGNATURE_INVALID'
  | 'SENDER_KEY_REVOKED'
  | 'WEAK_PASSPHRASE'
  | 'WRONG_PASSPHRASE'
  | 'BACKUP_NOT_FOUND'
  | 'BACKUP_MISMATCH'
  | 'NETWORK'
  | 'CANCELLED'
  | 'QUOTA'
  | 'SOURCE_CHANGED'
  | 'SERVER'

export class E2eeError extends Error {
  code: E2eeErrorCode
  detail?: string
  data?: { peers?: Array<{ userId: string; name?: string }> }
  constructor(code: E2eeErrorCode, detail?: string, data?: E2eeError['data']) {
    super(code)
    this.name = 'E2eeError'
    this.code = code
    this.detail = detail
    this.data = data
  }
}

/** Safe, user-facing text. Never includes key material or crypto internals. */
export const USER_MESSAGES: Record<E2eeErrorCode, string> = {
  NOT_LOGGED_IN: 'Please sign in again.',
  SENDER_KEY_MISSING: 'This browser does not hold your secure key. Set up a new secure key for this browser (media sent to your old key stays unreadable here).',
  RECIPIENT_KEY_MISSING: 'Some people in this conversation have not set up secure messaging yet, so media cannot be sent to them.',
  RECIPIENT_KEY_REVOKED: 'A recipient changed their secure key while you were sending. Please try again.',
  ENVELOPE_MISSING: 'This media was not shared with a key that you can use.',
  ENVELOPE_INVALID: 'The key information for this media is damaged and cannot be used.',
  WRONG_PRIVATE_KEY: 'This browser does not have the key needed to open this media. It may have been sent to a different browser or an older key.',
  UNSUPPORTED_VERSION: 'This media uses an encryption version this app does not support. Please update the app.',
  INVALID_MEDIA_CONTEXT: 'This media failed a security check and was not displayed.',
  UPLOAD_INCOMPLETE: 'The upload did not complete correctly. Nothing was sent. Please try again.',
  DOWNLOAD_INCOMPLETE: 'The download was interrupted or incomplete. Please try again.',
  INTEGRITY_FAILED: 'This media failed its integrity check (it may be damaged or tampered with) and was not displayed.',
  ACCESS_REVOKED: 'The sender has revoked access to this media.',
  ACCESS_EXPIRED: 'This media has expired and is no longer available.',
  VIEW_LIMIT: 'You have reached the maximum number of views for this media.',
  SESSION_EXPIRED: 'Your secure viewing session has expired.',
  KEY_CHANGED: 'A contact’s security key has changed. Check their security number with them, then accept the new key to continue.',
  KEY_UPGRADE_REQUIRED: 'Your secure key must be upgraded before you can send media (it cannot sign messages yet).',
  SIGNATURE_INVALID: 'The sender’s signature on this media is invalid, so it was not displayed.',
  SENDER_KEY_REVOKED: 'The sender’s key was revoked (possible compromise), so this media was not displayed.',
  WEAK_PASSPHRASE: 'Choose a recovery passphrase of at least 12 characters.',
  WRONG_PASSPHRASE: 'That recovery passphrase did not unlock the backup.',
  BACKUP_NOT_FOUND: 'There is no recovery backup for this account.',
  BACKUP_MISMATCH: 'The recovery backup does not match your current key, so it was not used.',
  NETWORK: 'Network problem. Please check your connection and try again. Interrupted uploads can be resumed.',
  CANCELLED: 'Transfer cancelled. You can resume an interrupted upload by sending the same file again.',
  QUOTA: 'This file is larger than your storage allowance or upload limit.',
  SOURCE_CHANGED: 'The file changed since the upload started. Discard the interrupted upload and send it again.',
  SERVER: 'The server could not complete the request.',
}

export const describeError = (e: unknown): string =>
  e instanceof E2eeError ? USER_MESSAGES[e.code] : 'Something went wrong. Please try again.'
