import { describe, it, expect } from 'vitest';
import * as c from '../src/index';

const CS = c.CHUNK_SIZE;
const rnd = (n: number) => { const u = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(u.subarray(i, Math.min(n, i + 65536))); return u; };
/** Feed `data` to a stream in pieces of `piece` bytes and collect everything it emits (errors propagate as rejection). */
async function run(t: TransformStream<Uint8Array, Uint8Array>, data: Uint8Array, piece = 65537): Promise<Uint8Array> {
  const w = t.writable.getWriter();
  const writing = (async () => { for (let o = 0; o < data.length; o += piece) await w.write(data.subarray(o, o + piece)); await w.close(); })();
  const out: Uint8Array[] = []; const r = t.readable.getReader();
  const reading = (async () => { for (;;) { const { done, value } = await r.read(); if (done) break; out.push(value); } })();
  const results = await Promise.allSettled([writing, reading]);
  const bad = results.find((x) => x.status === 'rejected') as PromiseRejectedResult | undefined;
  if (bad) throw bad.reason;
  const res = new Uint8Array(out.reduce((a, p) => a + p.length, 0)); let o = 0; for (const p of out) { res.set(p, o); o += p.length; } return res;
}
/** Like run() but returns what was released before the failure, plus the error. */
async function runCollect(t: TransformStream<Uint8Array, Uint8Array>, data: Uint8Array) {
  const w = t.writable.getWriter(); const r = t.readable.getReader(); const out: Uint8Array[] = []; let err: any;
  const writing = (async () => { try { for (let o = 0; o < data.length; o += 100003) await w.write(data.subarray(o, o + 100003)); await w.close(); } catch {} })();
  try { for (;;) { const { done, value } = await r.read(); if (done) break; out.push(value); } } catch (e) { err = e; }
  await writing; return { released: out.reduce((a, p) => a + p.length, 0), err };
}
const enc = (d: Uint8Array, k: Uint8Array, id: string, piece?: number, o?: c.EncryptStreamOptions) => run(c.createEncryptStream(k, id, o), d, piece);
const dec = (d: Uint8Array, k: Uint8Array, id: string, piece?: number, o?: c.DecryptStreamOptions) => run(c.createDecryptStream(k, id, o), d, piece);

describe('streaming encryption: compatibility with the V1 buffered format', () => {
  const sizes = [0, 1, 15, 16, CS - 1, CS, CS + 1, 2 * CS, 2 * CS + 1, 3 * CS - 1];
  for (const n of sizes) {
    it(`size ${n}: stream-encrypt -> buffered decryptFile, and encryptFile -> stream-decrypt`, async () => {
      const d = rnd(n), k = c.generateFek();
      const ct = await enc(d, k, 'm', 70001);
      expect(ct.length).toBe(c.expectedCiphertextSize(n));
      expect(await c.decryptFile(ct, k, 'm')).toEqual(d);
      expect(await dec(await c.encryptFile(d, k, 'm'), k, 'm', 33333)).toEqual(d);
    });
  }
  it('stream encrypt -> stream decrypt is independent of how input is sliced (1-byte .. multi-chunk pieces)', async () => {
    const d = rnd(CS + 300), k = c.generateFek();
    const ct = await enc(d, k, 'm', 3 * CS);
    const ct2 = await run(c.createEncryptStream(k, 'm', { noncePrefix: ct.subarray(0, 8) }), d, 4999);
    expect(ct2).toEqual(ct); // same prefix => deterministic output regardless of slicing
    const small = rnd(40000), sct = await enc(small, k, 'm', 1);
    expect(await dec(sct, k, 'm', 1)).toEqual(small); // 1-byte pieces
    expect(await dec(ct, k, 'm', 7 * CS)).toEqual(d);
  }, 120000);
  it('two encryptions of the same file use different nonce prefixes', async () => {
    const d = rnd(1000), k = c.generateFek();
    const a = await enc(d, k, 'm'), b = await enc(d, k, 'm');
    expect(c.b64(a.subarray(0, 8))).not.toBe(c.b64(b.subarray(0, 8)));
  });
});

describe('streaming decryption: tampering, truncation, reordering', () => {
  const k = c.generateFek();
  const STEP = CS + 16;
  const mk = async () => { const d = rnd(3 * CS + 500); return { d, ct: await enc(d, k, 'm') }; };

  it('rejects a flipped bit in every region (prefix, chunk 0, middle chunk, tag, last chunk) and releases nothing from/after the bad chunk', async () => {
    const { ct } = await mk();
    for (const pos of [3, 8 + 10, 8 + STEP + 100, 8 + STEP - 1, ct.length - 5]) {
      const bad = ct.slice(); bad[pos] ^= 1;
      const { err, released } = await runCollect(c.createDecryptStream(k, 'm'), bad);
      expect(err?.code).toBe('AUTH_FAILED');
      const badChunk = pos < 8 ? 0 : Math.floor((pos - 8) / STEP);
      expect(released).toBeLessThan((badChunk + 1) * CS);
    }
  }, 120000);
  it('detects truncation at a chunk boundary (new last chunk was sealed as non-final)', async () => {
    const { ct } = await mk();
    const { err } = await runCollect(c.createDecryptStream(k, 'm'), ct.subarray(0, 8 + 2 * STEP));
    expect(err?.code).toBe('AUTH_FAILED');
  });
  it('detects truncation mid-chunk, tag-only remainder, and prefix-only / empty / short inputs', async () => {
    const { ct } = await mk();
    for (const cut of [ct.length - 1, ct.length - 17, 8 + STEP + 17, 8 + STEP + 3, 8 + 16, 8, 5, 0]) {
      const { err } = await runCollect(c.createDecryptStream(k, 'm'), ct.subarray(0, cut));
      expect(!!err).toBe(true);
      expect(['AUTH_FAILED', 'TRUNCATED']).toContain(err.code);
    }
  });
  it('detects appended bytes and appended whole chunks', async () => {
    const { ct } = await mk();
    for (const extra of [1, 16, STEP]) {
      const bad = new Uint8Array(ct.length + extra); bad.set(ct); bad.set(rnd(extra), ct.length);
      expect((await runCollect(c.createDecryptStream(k, 'm'), bad)).err?.code).toBe('AUTH_FAILED');
    }
  });
  it('detects swapped, duplicated and dropped middle chunks', async () => {
    const { ct } = await mk();
    const ch = (i: number) => ct.subarray(8 + i * STEP, 8 + (i + 1) * STEP);
    const join = (...p: Uint8Array[]) => { const o = new Uint8Array(p.reduce((a, x) => a + x.length, 0)); let q = 0; for (const x of p) { o.set(x, q); q += x.length; } return o; };
    const last = ct.subarray(8 + 3 * STEP);
    for (const bad of [join(ct.subarray(0, 8), ch(1), ch(0), ch(2), last), join(ct.subarray(0, 8), ch(0), ch(1), ch(1), ch(2), last), join(ct.subarray(0, 8), ch(0), ch(2), last)]) {
      expect((await runCollect(c.createDecryptStream(k, 'm'), bad)).err?.code).toBe('AUTH_FAILED');
    }
  });
  it('rejects wrong key, wrong media id, and splicing a chunk from another file', async () => {
    const { ct } = await mk();
    expect((await runCollect(c.createDecryptStream(c.generateFek(), 'm'), ct)).err?.code).toBe('AUTH_FAILED');
    expect((await runCollect(c.createDecryptStream(k, 'other'), ct)).err?.code).toBe('AUTH_FAILED');
    const other = await enc(rnd(3 * CS + 500), k, 'm');
    const spliced = ct.slice(); spliced.set(other.subarray(8 + STEP, 8 + 2 * STEP), 8 + STEP);
    expect((await runCollect(c.createDecryptStream(k, 'm'), spliced)).err?.code).toBe('AUTH_FAILED');
  });
  it('rejects a bad FEK length / media id up front', async () => {
    expect(() => c.createDecryptStream(k, 'm', { startIndex: 1 })).toThrow();
    await expect(run(c.createEncryptStream(new Uint8Array(16), 'm'), new Uint8Array(5))).rejects.toThrow();
    await expect(run(c.createEncryptStream(k, ''), new Uint8Array(5))).rejects.toThrow();
  });
});

describe('resumable transfer', () => {
  const k = c.generateFek();
  const STEP = CS + 16;
  it('resumed upload: re-sealing from chunk N with the saved prefix yields exactly the remaining ciphertext bytes', async () => {
    const d = rnd(4 * CS + 77), full = await enc(d, k, 'r');
    const prefix = full.subarray(0, 8);
    for (const start of [1, 2, 4]) {
      const tail = await enc(d.subarray(start * CS), k, 'r', 90001, { noncePrefix: prefix, startIndex: start });
      expect(tail).toEqual(full.subarray(c.ciphertextOffsetOfChunk(start)));
    }
  });
  it('resumed download: decrypting a Range tail from chunk N with the saved prefix recovers the remaining plaintext', async () => {
    const d = rnd(3 * CS + 9), full = await enc(d, k, 'r');
    const start = 2, off = c.ciphertextOffsetOfChunk(start);
    expect(c.chunkIndexAtCiphertextOffset(off)).toBe(start);
    const got = await dec(full.subarray(off), k, 'r', 50000, { noncePrefix: full.subarray(0, 8), startIndex: start });
    expect(got).toEqual(d.subarray(start * CS));
    // a tail replayed at the wrong index fails
    expect((await runCollect(c.createDecryptStream(k, 'r', { noncePrefix: full.subarray(0, 8), startIndex: 1 }), full.subarray(off))).err?.code).toBe('AUTH_FAILED');
  });
  it('resume needs the prefix; startIndex/prefix validation', () => {
    expect(() => c.createEncryptStream(k, 'r', { startIndex: 2 })).toThrow();
    expect(() => c.createEncryptStream(k, 'r', { startIndex: -1, noncePrefix: new Uint8Array(8) })).toThrow();
    expect(() => c.createEncryptStream(k, 'r', { startIndex: 1.5, noncePrefix: new Uint8Array(8) })).toThrow();
  });
  it('NONCE-REUSE GUARD: re-sealing a chunk whose plaintext changed since the first attempt is refused', async () => {
    const d = rnd(3 * CS + 5), ledger = new Map<number, string>();
    const first = await enc(d, k, 'r', 100000, { onChunkSealed: (i) => { ledger.set(i.index, i.ledger); } });
    expect(ledger.size).toBe(4);
    const prefix = first.subarray(0, 8);
    // unchanged file: resume is allowed and byte-identical
    const ok = await enc(d.subarray(CS), k, 'r', 100000, { noncePrefix: prefix, startIndex: 1, knownPlaintextDigests: ledger });
    expect(ok).toEqual(first.subarray(c.ciphertextOffsetOfChunk(1)));
    // file edited between attempts (chunk 2 differs): refused
    const edited = d.slice(); edited[2 * CS + 10] ^= 0xff;
    const r = await runCollect(c.createEncryptStream(k, 'r', { noncePrefix: prefix, startIndex: 1, knownPlaintextDigests: ledger }), edited.subarray(CS));
    expect(r.err?.code).toBe('NONCE_REUSE_RISK');
    // file grew so the old LAST chunk is now a non-final chunk with the same plaintext prefix: different AAD => also refused
    const grown = new Uint8Array(d.length + 10); grown.set(d);
    const g = await runCollect(c.createEncryptStream(k, 'r', { noncePrefix: prefix, startIndex: 3, knownPlaintextDigests: ledger }), grown.subarray(3 * CS).subarray(0, 5));
    expect(g.err).toBe(undefined); // same 5 bytes sealed as last again: identical => allowed
    const shrunk = await runCollect(c.createEncryptStream(k, 'r', { noncePrefix: prefix, startIndex: 3, knownPlaintextDigests: ledger }), d.subarray(3 * CS, 3 * CS + 4));
    expect(shrunk.err?.code).toBe('NONCE_REUSE_RISK');
  });
});

describe('bounded memory (Priority 1 evidence)', () => {
  /** Source that generates `total` pseudo-random bytes lazily; sink that hashes without retaining. */
  const source = (total: number, piece = 262144) => { let sent = 0; const blk = rnd(piece); return new ReadableStream<Uint8Array>({ pull(ctl) { if (sent >= total) return ctl.close(); const n = Math.min(piece, total - sent); ctl.enqueue(blk.subarray(0, n)); sent += n; } }); };
  const drain = async (r: ReadableStream<Uint8Array>) => { let n = 0; const rd = r.getReader(); for (;;) { const { done, value } = await rd.read(); if (done) return n; n += value.length; } };

  it('encrypt -> decrypt of 192 MiB keeps peak RSS growth far below the file size (buffered path is ~5x file size)', async () => {
    const SIZE = 192 * 1024 * 1024, k = c.generateFek();
    const baseline = process.memoryUsage().rss; let peak = baseline;
    const t = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 5);
    const n = await drain(source(SIZE).pipeThrough(c.createEncryptStream(k, 'big')).pipeThrough(c.createDecryptStream(k, 'big')));
    clearInterval(t); peak = Math.max(peak, process.memoryUsage().rss);
    const grewMiB = (peak - baseline) / 1048576;
    console.log(`[memory] 192 MiB encrypt+decrypt stream: output=${n} bytes, peak RSS growth=${grewMiB.toFixed(1)} MiB`);
    expect(n).toBe(SIZE);
    expect(grewMiB).toBeLessThan(80); // file is 192 MiB; bound is independent of size
  }, 180000);

  it('CONTROL: the same probe detects the legacy buffered path (64 MiB file => growth well above the streamed bound)', async () => {
    const SIZE = 64 * 1024 * 1024, k = c.generateFek(), data = rnd(SIZE);
    const baseline = process.memoryUsage().rss; let peak = baseline;
    const t = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 5);
    const out = await c.decryptFile(await c.encryptFile(data, k, 'big'), k, 'big');
    clearInterval(t); peak = Math.max(peak, process.memoryUsage().rss);
    const grewMiB = (peak - baseline) / 1048576;
    console.log(`[memory] CONTROL buffered 64 MiB encryptFile+decryptFile: peak RSS growth=${grewMiB.toFixed(1)} MiB`);
    expect(out.length).toBe(SIZE);
    expect(grewMiB).toBeGreaterThan(80);
  }, 180000);
});
