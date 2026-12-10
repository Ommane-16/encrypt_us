import { describe, it, expect } from 'vitest';
import * as c from '../src/index';

const bytes = (n: number) => { const u = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(u.subarray(i, Math.min(n, i + 65536))); return u; };

describe('envelope crypto', () => {
  it('round-trips multi-chunk files', async () => {
    const d = bytes(c.CHUNK_SIZE * 2 + 123), k = c.generateFek();
    expect(await c.decryptFile(await c.encryptFile(d, k, 'm1'), k, 'm1')).toEqual(d);
  });
  it('handles empty file', async () => {
    const k = c.generateFek();
    expect((await c.decryptFile(await c.encryptFile(new Uint8Array(0), k, 'm'), k, 'm')).length).toBe(0);
  });
  it('rejects wrong key', async () => {
    const d = bytes(1000), e = await c.encryptFile(d, c.generateFek(), 'm');
    await expect(c.decryptFile(e, c.generateFek(), 'm')).rejects.toThrow();
  });
  it('rejects tampering, truncation, and wrong media id', async () => {
    const k = c.generateFek(), e = await c.encryptFile(bytes(c.CHUNK_SIZE * 2 + 5), k, 'm');
    const t = e.slice(); t[100] ^= 1;
    await expect(c.decryptFile(t, k, 'm')).rejects.toThrow();
    await expect(c.decryptFile(e.subarray(0, 8 + c.CHUNK_SIZE + 16), k, 'm')).rejects.toThrow(); // dropped tail chunks
    await expect(c.decryptFile(e, k, 'other')).rejects.toThrow();
  });
  it('rejects reordered chunks', async () => {
    const k = c.generateFek(), e = await c.encryptFile(bytes(c.CHUNK_SIZE * 2), k, 'm'), s = c.CHUNK_SIZE + 16;
    const sw = new Uint8Array(e.length); sw.set(e.subarray(0, 8));
    sw.set(e.subarray(8 + s, 8 + 2 * s), 8); sw.set(e.subarray(8, 8 + s), 8 + s); sw.set(e.subarray(8 + 2 * s), 8 + 2 * s);
    await expect(c.decryptFile(sw, k, 'm')).rejects.toThrow();
  });
  it('wraps FEK per recipient; others and wrong context fail', async () => {
    const bob = await c.generateIdentityKeyPair(), eve = await c.generateIdentityKeyPair(), fek = c.generateFek();
    const w = await c.wrapFek(fek, bob.publicKey, 'media1|bob');
    expect(await c.unwrapFek(w, bob.privateKeyJwk, 'media1|bob')).toEqual(fek);
    await expect(c.unwrapFek(w, eve.privateKeyJwk, 'media1|bob')).rejects.toThrow();
    await expect(c.unwrapFek(w, bob.privateKeyJwk, 'media1|eve')).rejects.toThrow();
  });
});

describe('envelope crypto (extended)', () => {
  it('two recipients get independent envelopes for ONE shared FEK; each decrypts, neither can use the other\'s', async () => {
    const alice = await c.generateIdentityKeyPair(), bob = await c.generateIdentityKeyPair(), eve = await c.generateIdentityKeyPair();
    const fek = c.generateFek(), mediaId = 'm-1';
    const ca = c.envelopeContext(mediaId, 'alice', 'k-a'), cb = c.envelopeContext(mediaId, 'bob', 'k-b');
    const wa = await c.wrapFek(fek, alice.publicKey, ca), wb = await c.wrapFek(fek, bob.publicKey, cb);
    expect(wa.wrapped).not.toBe(wb.wrapped);
    expect(wa.ephemeralPublicKey).not.toBe(wb.ephemeralPublicKey);
    expect(await c.unwrapFek(wa, alice.privateKeyJwk, ca)).toEqual(fek);
    expect(await c.unwrapFek(wb, bob.privateKeyJwk, cb)).toEqual(fek);
    await expect(c.unwrapFek(wa, bob.privateKeyJwk, ca)).rejects.toThrow();
    await expect(c.unwrapFek(wb, alice.privateKeyJwk, cb)).rejects.toThrow();
    await expect(c.unwrapFek(wb, eve.privateKeyJwk, cb)).rejects.toThrow();
  });
  it('wrapping the same FEK twice for one recipient yields different envelopes (fresh ephemeral key/salt/iv)', async () => {
    const bob = await c.generateIdentityKeyPair(), fek = c.generateFek(), ctx = c.envelopeContext('m', 'bob', 'k');
    const a = await c.wrapFek(fek, bob.publicKey, ctx), b = await c.wrapFek(fek, bob.publicKey, ctx);
    expect(a.wrapped).not.toBe(b.wrapped); expect(a.salt).not.toBe(b.salt); expect(a.iv).not.toBe(b.iv);
  });
  it('envelope is bound to media id, recipient id and key id', async () => {
    const bob = await c.generateIdentityKeyPair(), fek = c.generateFek();
    const w = await c.wrapFek(fek, bob.publicKey, c.envelopeContext('m1', 'bob', 'k1'));
    for (const bad of [c.envelopeContext('m2', 'bob', 'k1'), c.envelopeContext('m1', 'eve', 'k1'), c.envelopeContext('m1', 'bob', 'k2')]) {
      await expect(c.unwrapFek(w, bob.privateKeyJwk, bad)).rejects.toThrow();
    }
  });
  it('rejects context injection with the separator', () => {
    expect(() => c.envelopeContext('m|x', 'bob', 'k')).toThrow();
    expect(() => c.envelopeContext('', 'bob', 'k')).toThrow();
  });
  it('rejects every modified envelope field', async () => {
    const bob = await c.generateIdentityKeyPair(), other = await c.generateIdentityKeyPair(), ctx = c.envelopeContext('m', 'bob', 'k');
    const w = await c.wrapFek(c.generateFek(), bob.publicKey, ctx);
    const flip = (s: string) => { const u = c.unb64(s); u[0] ^= 1; return c.b64(u); };
    for (const f of ['salt', 'iv', 'wrapped'] as const) await expect(c.unwrapFek({ ...w, [f]: flip(w[f]) }, bob.privateKeyJwk, ctx)).rejects.toThrow();
    await expect(c.unwrapFek({ ...w, ephemeralPublicKey: other.publicKey }, bob.privateKeyJwk, ctx)).rejects.toThrow();
    await expect(c.unwrapFek({ ...w, wrapped: 'AAAA' }, bob.privateKeyJwk, ctx)).rejects.toThrow('invalid envelope');
    await expect(c.unwrapFek({ ...w, iv: 'not base64!' }, bob.privateKeyJwk, ctx)).rejects.toThrow();
  });
  it('validates public keys (format, length, on-curve)', async () => {
    const good = await c.generateIdentityKeyPair();
    await expect(c.assertValidPublicKey(good.publicKey)).resolves.toBeUndefined();
    await expect(c.assertValidPublicKey('AAAA')).rejects.toThrow();
    const bad = c.unb64(good.publicKey); bad[40] ^= 0xff; // almost surely off-curve
    await expect(c.assertValidPublicKey(c.b64(bad))).rejects.toThrow();
    const wrongPrefix = c.unb64(good.publicKey); wrongPrefix[0] = 0x02;
    await expect(c.assertValidPublicKey(c.b64(wrongPrefix))).rejects.toThrow();
    await expect(c.wrapFek(c.generateFek(), 'AAAA', 'x|y')).rejects.toThrow();
  });
  it('non-extractable device key pair works for unwrap and cannot be exported', async () => {
    const kp = await c.generateDeviceKeyPair(), fek = c.generateFek(), ctx = c.envelopeContext('m', 'u', 'k');
    const w = await c.wrapFek(fek, kp.publicKey, ctx);
    expect(await c.unwrapFek(w, kp.privateKey, ctx)).toEqual(fek);
    expect(kp.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey('jwk', kp.privateKey)).rejects.toThrow();
  });
  it('rejects invalid / truncated / garbage ciphertext', async () => {
    const k = c.generateFek();
    await expect(c.decryptFile(new Uint8Array(0), k, 'm')).rejects.toThrow();
    await expect(c.decryptFile(new Uint8Array(10), k, 'm')).rejects.toThrow();
    await expect(c.decryptFile(bytes(500), k, 'm')).rejects.toThrow();
    const e = await c.encryptFile(bytes(100), k, 'm');
    const extra = new Uint8Array(e.length + 5); extra.set(e);
    await expect(c.decryptFile(extra, k, 'm')).rejects.toThrow(); // trailing garbage
  });
  it('chunk boundary sizes round-trip and match expectedCiphertextSize', async () => {
    const k = c.generateFek();
    for (const n of [1, c.CHUNK_SIZE - 1, c.CHUNK_SIZE, c.CHUNK_SIZE + 1, 2 * c.CHUNK_SIZE]) {
      const d = bytes(n), e = await c.encryptFile(d, k, 'm');
      expect(e.length).toBe(c.expectedCiphertextSize(n));
      const out = await c.decryptFile(e, k, 'm');
      expect(out.length).toBe(d.length);
      expect(Buffer.compare(Buffer.from(out), Buffer.from(d))).toBe(0);
    }
    expect(c.expectedCiphertextSize(0)).toBe(8 + 16);
  });
  it('never reuses a (key, nonce) pair: random per-file nonce prefix + per-chunk counter', async () => {
    const k = c.generateFek(), d = bytes(c.CHUNK_SIZE * 2);
    const a = await c.encryptFile(d, k, 'm'), b = await c.encryptFile(d, k, 'm');
    expect(c.b64(a.subarray(0, 8))).not.toBe(c.b64(b.subarray(0, 8)));
    expect(a.subarray(8)).not.toEqual(b.subarray(8));
  });
  it('large-file round trip (24 MiB)', async () => {
    const d = bytes(24 * 1024 * 1024 + 7), k = c.generateFek();
    const out = await c.decryptFile(await c.encryptFile(d, k, 'big'), k, 'big');
    expect(out.length).toBe(d.length);
    expect(Buffer.compare(Buffer.from(out), Buffer.from(d))).toBe(0);
  }, 60000);
  it('link-secret FEK wrapping binds media id and secret', async () => {
    const fek = c.generateFek(), s = c.generateLinkSecret(), e = await c.encryptFekWithSecret(fek, s, 'm1');
    expect(await c.decryptFekWithSecret(e, s, 'm1')).toEqual(fek);
    await expect(c.decryptFekWithSecret(e, s, 'm2')).rejects.toThrow();
    await expect(c.decryptFekWithSecret(e, c.generateLinkSecret(), 'm1')).rejects.toThrow();
  });
  it('base64 helpers are strict and Buffer-free', () => {
    expect(() => c.unb64('###')).toThrow();
    expect(c.b64(new Uint8Array([1, 2, 3, 250]))).toBe(btoa(String.fromCharCode(1, 2, 3, 250)));
    expect(c.unb64(c.b64(bytes(100000))).length).toBe(100000);
  });
  it('fingerprint is stable sha256 of the raw key', async () => {
    const kp = await c.generateIdentityKeyPair();
    expect(await c.publicKeyFingerprint(kp.publicKey)).toBe(await c.publicKeyFingerprint(kp.publicKey));
    expect(await c.publicKeyFingerprint(kp.publicKey)).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe('identity bundle, safety numbers, signed manifests, backup', () => {
  const mkManifest = (over: Partial<c.MediaManifest> = {}): c.MediaManifest => ({
    mediaId: 'm1', conversationId: 'c1', senderId: 'alice', senderKeyId: 'k-a', ciphertextSha256: 'ab'.repeat(32), plaintextSize: 1234,
    filename: 'a.mp4', mimeType: 'video/mp4', signedAt: '2026-11-17T10:00:00.000Z', recipients: [{ userId: 'bob', keyId: 'k-b' }, { userId: 'alice', keyId: 'k-a' }], ...over,
  });

  it('bundle: ECDH and signing keys are different keys; fingerprint covers both and differs from the legacy one', async () => {
    const b = await c.generateIdentityBundle();
    expect(b.ecdhPublicKey).not.toBe(b.signingPublicKey);
    expect(b.ecdhPrivateKeyJwk.d).not.toBe(b.signingPrivateKeyJwk.d);
    await c.assertValidPublicKey(b.signingPublicKey);
    const f2 = await c.bundleFingerprint(b.ecdhPublicKey, b.signingPublicKey), f1 = await c.bundleFingerprint(b.ecdhPublicKey);
    expect(f2).toMatch(/^[0-9a-f]{64}$/); expect(f2).not.toBe(f1);
    const other = await c.generateIdentityBundle();
    expect(await c.bundleFingerprint(b.ecdhPublicKey, other.signingPublicKey)).not.toBe(f2); // swapping only the signing key changes it
  });

  it('safety number: 60 digits, symmetric, and changes when ANY key or user changes', async () => {
    const A = { userId: 'alice', fingerprint: 'aa'.repeat(32) }, B = { userId: 'bob', fingerprint: 'bb'.repeat(32) };
    const n = await c.safetyNumber(A, B);
    expect(n).toMatch(/^(\d{5} ){11}\d{5}$/);
    expect(await c.safetyNumber(B, A)).toBe(n);
    expect(await c.safetyNumber(A, { ...B, fingerprint: 'bc'.repeat(32) })).not.toBe(n);
    expect(await c.safetyNumber({ ...A, userId: 'alicf' }, B)).not.toBe(n);
    expect(await c.verificationPayload(A, B)).toBe(await c.verificationPayload(B, A));
  });

  it('manifest signature verifies; EVERY signed field is bound', async () => {
    const b = await c.generateIdentityBundle(), keys = await c.importPrivateKeysNonExtractable(b.ecdhPrivateKeyJwk, b.signingPrivateKeyJwk);
    const m = mkManifest(), sig = await c.signManifest(m, keys.signing);
    expect(await c.verifyManifest(m, sig, b.signingPublicKey)).toBe(true);
    expect(await c.verifyManifest({ ...m, recipients: [...m.recipients].reverse() }, sig, b.signingPublicKey)).toBe(true); // order-insensitive set
    const tampered: Array<Partial<c.MediaManifest>> = [
      { mediaId: 'm2' }, { conversationId: 'c2' }, { senderId: 'mallory' }, { senderKeyId: 'k-x' }, { ciphertextSha256: 'cd'.repeat(32) },
      { plaintextSize: 1235 }, { filename: 'b.mp4' }, { mimeType: 'video/webm' }, { signedAt: '2026-11-17T10:00:01.000Z' },
      { recipients: [{ userId: 'bob', keyId: 'k-b' }] }, { recipients: [...m.recipients, { userId: 'eve', keyId: 'k-e' }] },
    ];
    for (const t of tampered) expect(await c.verifyManifest({ ...m, ...t }, sig, b.signingPublicKey)).toBe(false);
    const other = await c.generateIdentityBundle();
    expect(await c.verifyManifest(m, sig, other.signingPublicKey)).toBe(false);          // wrong signer
    expect(await c.verifyManifest(m, 'AAAA', b.signingPublicKey)).toBe(false);            // malformed signature
    expect(await c.verifyManifest(m, sig, 'AAAA')).toBe(false);                           // malformed key
    expect(() => c.canonicalManifest(mkManifest({ filename: 'a\nmediaId=evil' }))).toThrow(); // no field injection
    expect(keys.signing.extractable).toBe(false);
  });

  it('canonical manifest has a fixed, documented byte layout (test vector)', () => {
    expect(new TextDecoder().decode(c.canonicalManifest(mkManifest()))).toBe([
      'encryptus-media-manifest-v1', 'mediaId=m1', 'conversationId=c1', 'senderId=alice', 'senderKeyId=k-a', `ciphertextSha256=${'ab'.repeat(32)}`,
      'plaintextSize=1234', 'filename=a.mp4', 'mimeType=video/mp4', 'signedAt=2026-11-17T10:00:00.000Z', 'recipients=alice:k-a,bob:k-b',
    ].join('\n'));
  });

  it('sanitizeFilename strips paths and unsafe characters', () => {
    expect(c.sanitizeFilename('../../etc/passwd')).toBe('passwd');
    expect(c.sanitizeFilename('C:\\x\\my file (1).mp4')).toBe('my_file__1_.mp4');
    expect(c.sanitizeFilename('ok-name_1.2.pdf')).toBe('ok-name_1.2.pdf');
  });

  describe('backup', () => {
    const PASS = 'correct horse battery staple';
    it('round-trips both private keys and still produces working non-extractable keys (second-browser recovery)', async () => {
      const b = await c.generateIdentityBundle();
      const backup = await c.createBackup([{ keyId: 'k1', ecdhJwk: b.ecdhPrivateKeyJwk, signingJwk: b.signingPrivateKeyJwk }], PASS, 'user-1');
      expect(backup.kdf).toMatchObject({ name: 'argon2id', m: 65536, t: 3, p: 1 });
      expect(JSON.stringify(backup)).not.toContain(b.ecdhPrivateKeyJwk.d as string);
      const [rec] = await c.openBackup(backup, PASS, 'user-1');
      const keys = await c.importPrivateKeysNonExtractable(rec.ecdhJwk, rec.signingJwk);
      const fek = c.generateFek(), ctx = c.envelopeContext('m', 'user-1', 'k1');
      expect(await c.unwrapFek(await c.wrapFek(fek, b.ecdhPublicKey, ctx), keys.ecdh, ctx)).toEqual(fek);
      const m: c.MediaManifest = { mediaId: 'm', conversationId: 'c', senderId: 'user-1', senderKeyId: 'k1', ciphertextSha256: '00'.repeat(32), plaintextSize: 1, filename: 'f', mimeType: 'a/b', signedAt: 'x', recipients: [] };
      expect(await c.verifyManifest(m, await c.signManifest(m, keys.signing), b.signingPublicKey)).toBe(true);
    }, 30000);
    it('rejects wrong passphrase, other user\'s id, tampered KDF params/salt/ciphertext, weak passphrases, unreasonable params', async () => {
      const b = await c.generateIdentityBundle(), rec = [{ keyId: 'k1', ecdhJwk: b.ecdhPrivateKeyJwk, signingJwk: b.signingPrivateKeyJwk }];
      const bk = await c.createBackup(rec, PASS, 'user-1');
      await expect(c.openBackup(bk, PASS + 'x', 'user-1')).rejects.toThrow(/wrong passphrase/);
      await expect(c.openBackup(bk, PASS, 'user-2')).rejects.toThrow(/wrong passphrase/);                 // bound to the account
      await expect(c.openBackup({ ...bk, kdf: { ...bk.kdf, salt: c.b64(new Uint8Array(16)) } }, PASS, 'user-1')).rejects.toThrow();
      await expect(c.openBackup({ ...bk, kdf: { ...bk.kdf, t: 4 } }, PASS, 'user-1')).rejects.toThrow();
      const ct = c.unb64(bk.ct); ct[5] ^= 1;
      await expect(c.openBackup({ ...bk, ct: c.b64(ct) }, PASS, 'user-1')).rejects.toThrow(/wrong passphrase/);
      await expect(c.createBackup(rec, 'short', 'user-1')).rejects.toThrow(/too short/);
      await expect(c.createBackup([], PASS, 'user-1')).rejects.toThrow();
      for (const kdf of [{ ...bk.kdf, m: 1 << 30 }, { ...bk.kdf, t: 1 }, { ...bk.kdf, p: 64 }, { ...bk.kdf, name: 'pbkdf2' as any }]) {
        await expect(c.openBackup({ ...bk, kdf }, PASS, 'user-1')).rejects.toThrow(/unsupported/); // cannot be used to force huge work
      }
      expect(JSON.stringify(bk)).not.toContain(PASS);
    }, 60000);
    it('two backups of the same keys differ (fresh salt and iv)', async () => {
      const b = await c.generateIdentityBundle(), rec = [{ keyId: 'k1', ecdhJwk: b.ecdhPrivateKeyJwk, signingJwk: b.signingPrivateKeyJwk }];
      const x = await c.createBackup(rec, PASS, 'u'), y = await c.createBackup(rec, PASS, 'u');
      expect(x.kdf.salt).not.toBe(y.kdf.salt); expect(x.iv).not.toBe(y.iv); expect(x.ct).not.toBe(y.ct);
    }, 30000);
  });
});
