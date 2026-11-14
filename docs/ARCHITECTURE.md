# EncryptUs — Initial Architecture Notes

## Current status

This document records the initial product direction. It is not a description of a completed or production-verified implementation.

## Product shape

EncryptUs is intended to provide a web-based messaging experience for sharing media and files with controlled access.

## Intended high-level components

- **Web client:** user interface for conversations, sending media, and viewing shared content.
- **API:** authentication, authorization, conversation and media metadata, and access-policy enforcement.
- **Database:** user, conversation, media, recipient, and policy metadata.
- **Object storage:** storage for encrypted media objects.
- **Crypto package:** client-side media encryption and recipient-specific key envelopes.

These are intended components; their implementation and integration will be documented as they are added.

## Security direction

The intended design is to encrypt media on the sender's device and allow authorized recipients to decrypt it on their own devices. The server should store ciphertext and recipient-specific wrapped file keys rather than plaintext file-encryption keys.

This target architecture is not yet a security guarantee. The actual implementation, key lifecycle, browser threat model, and deployment controls must be reviewed and tested before claiming end-to-end encryption.

## Open design and implementation work

- Recipient public-key registration, authenticity, rotation, and revocation.
- Secure private-key storage, recovery, and device changes.
- Recipient-specific wrapped-key persistence and authorization.
- Secure send and receive integration.
- Session management and revocation.
- Tamper-evident audit records.
- Security testing, deployment hardening, and independent review.
