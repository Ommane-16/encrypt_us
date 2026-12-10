import { describe, it, expect } from 'vitest';
import * as c from '../src/index';

const CS = c.CHUNK_SIZE;
const rnd = (n: number) => { const u = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(u.subarray(i, Math.min(n, i + 65536))); return u; };
async function collect(t: TransformStream<Uint8Array, Uint8Array>, data: Uint8Array, onChunk?: (i: number) => void | Promise<void>) {
  const w = t.writable.getWriter(), r = t.readable.getReader(); const out: Uint8Array[] = []; let err: any;
  const writing = (async () => { try { for (let o = 0; o < data.length; o += 100003) await w.write(data.subarray(o, o + 100003)); await w.close(); } catch {} })();
  try { for (;;) { const { done, value } = await r.read(); if (done) break; out.push(value); await onChunk?.(out.length - 1); } } catch (e) { err = e; }
  await writing; return { out, err };
}
const join = (p: Uint8Array[]) => { const o = new Uint8Array(p.reduce((a, x) => a + x.length, 0)); let q = 0; for (const x of p) { o.set(x, q); q += x.length; } return o; };
const k = c.generateFek();

describe('mandatory resume ledger', () => {
  it('fresh upload records one authenticated entry per chunk and output decrypts', async () => {
    const d = rnd(3 * CS + 11), store = new c.MemoryLedgerStore();
    const b = await c.beginResumableEncryption(k, 'm', store);
    expect(b.startIndex).toBe(0); expect(b.resumed).toBe(false);
    const { out, err } = await collect(b.stream, d);
    expect(err).toBe(undefined);
    expect(store.records).toHaveLength(1 + 4);
    expect(await c.decryptFile(join(out), k, 'm')).toEqual(d);
  });
  it('ledger record is PERSISTED BEFORE the ciphertext is released', async () => {
    const d = rnd(2 * CS + 1), store = new c.MemoryLedgerStore();
    const b = await c.beginResumableEncryption(k, 'm', store);
    const seen: number[] = [];
    await collect(b.stream, d, (i) => { seen.push(store.records.length - 1 - i); });
    // output piece 0 is the prefix; piece i>=1 is chunk i-1 and its record must already exist
    for (let i = 1; i < seen.length; i++) expect(store.records.length).toBeGreaterThan(i);
    expect(seen[1]).toBeGreaterThan(-1);
  });
  it('a failing store aborts the stream and releases NO chunk', async () => {
    const store = new c.MemoryLedgerStore(); let n = 0; const orig = store.append.bind(store);
    store.append = async (r) => { if (n++ >= 1) throw new Error('disk full'); await orig(r); };
    const b = await c.beginResumableEncryption(k, 'm', store);
    const { out, err } = await collect(b.stream, rnd(2 * CS));
    expect(err?.code).toBe('LEDGER_STORE_FAILED');
    expect(out.length).toBeLessThan(2); // at most the 8-byte prefix
  });
  it('interrupted upload resumes byte-identically from the server-acknowledged chunk', async () => {
    const d = rnd(4 * CS + 5), store = new c.MemoryLedgerStore();
    const full = await (async () => { const s2 = new c.MemoryLedgerStore(); const b = await c.beginResumableEncryption(k, 'm', s2); return { b, ...(await collect(b.stream, d)), s2 }; })();
    // simulate: first attempt sealed 3 chunks locally, server acked only 2
    const first = await c.beginResumableEncryption(k, 'm', store);
    const prefix = first.noncePrefix; // drive a partial run: feed 3 chunks then abort
    const w = first.stream.writable.getWriter(); const r = first.stream.readable.getReader();
    const got: Uint8Array[] = []; const rd = (async () => { try { for (;;) { const x = await r.read(); if (x.done) break; got.push(x.value); } } catch {} })();
    await w.write(d.subarray(0, 3 * CS + 1)); await new Promise((r2) => setTimeout(r2, 200)); await w.abort(new Error('network down')); await rd;
    expect(store.records.length).toBeGreaterThanOrEqual(1 + 3);
    const resumed = await c.beginResumableEncryption(k, 'm', store, { serverAckedChunks: 2 });
    expect(resumed.resumed).toBe(true); expect(resumed.startIndex).toBe(2);
    expect(resumed.noncePrefix).toEqual(prefix);
    const tail = await collect(resumed.stream, d.subarray(2 * CS));
    expect(tail.err).toBe(undefined);
    const prefixBytes = got[0]; // first output piece was the 8-byte prefix
    const assembled = join([prefixBytes, ...got.slice(1, 3), ...tail.out]); // chunks 0,1 (acked) + resumed tail
    expect(await c.decryptFile(assembled, k, 'm')).toEqual(d);
    expect(store.records).toHaveLength(1 + 5);
  });
  it('resume with a CHANGED file is refused (NONCE_REUSE_RISK), even though the caller did nothing special', async () => {
    const d = rnd(3 * CS + 5), store = new c.MemoryLedgerStore();
    await collect((await c.beginResumableEncryption(k, 'm', store)).stream, d);
    const edited = d.slice(); edited[CS + 7] ^= 1;
    const r = await c.beginResumableEncryption(k, 'm', store, { serverAckedChunks: 1 });
    expect((await collect(r.stream, edited.subarray(CS))).err?.code).toBe('NONCE_REUSE_RISK');
    const grown = new Uint8Array(d.length + 1); grown.set(d); // last chunk's final-flag would change
    const r2 = await c.beginResumableEncryption(k, 'm', store, { serverAckedChunks: 3 });
    expect((await collect(r2.stream, grown.subarray(3 * CS))).err?.code).toBe('NONCE_REUSE_RISK');
  });
  it('refuses to resume when the ledger is missing or shorter than what the server acknowledged', async () => {
    await expect(c.beginResumableEncryption(k, 'm', new c.MemoryLedgerStore(), { serverAckedChunks: 2 })).rejects.toThrow();
    const store = new c.MemoryLedgerStore(); await collect((await c.beginResumableEncryption(k, 'm', store)).stream, rnd(2 * CS + 1));
    store.records = store.records.slice(0, 2); // rolled back to header + chunk 0
    const e = await c.beginResumableEncryption(k, 'm', store, { serverAckedChunks: 2 }).catch((x) => x);
    expect(e.code).toBe('LEDGER_BEHIND');
  });
  it('detects tampered, reordered, deleted, duplicated, foreign and wrong-key ledgers', async () => {
    const mk = async () => { const s = new c.MemoryLedgerStore(); await collect((await c.beginResumableEncryption(k, 'm', s)).stream, rnd(3 * CS + 1)); return s; };
    const code = async (s: c.LedgerStore, key = k, id = 'm') => (await c.beginResumableEncryption(key, id, s, { serverAckedChunks: 1 }).catch((x) => x)).code;
    let s = await mk(); (s.records[2] as any).ledger = 'ff:0'; expect(await code(s)).toBe('LEDGER_TAMPERED');
    s = await mk(); (s.records[1] as any).ciphertextSha256 = 'x'; expect(await code(s)).toBe('LEDGER_TAMPERED');
    s = await mk(); [s.records[1], s.records[2]] = [s.records[2], s.records[1]]; expect(await code(s)).toBe('LEDGER_TAMPERED');
    s = await mk(); s.records.splice(2, 1); expect(await code(s)).toBe('LEDGER_TAMPERED');
    s = await mk(); s.records.splice(2, 0, { ...s.records[1] }); expect(await code(s)).toBe('LEDGER_TAMPERED');
    s = await mk(); (s.records[0] as any).noncePrefix = c.b64(new Uint8Array(8)); expect(await code(s)).toBe('LEDGER_TAMPERED');
    s = await mk(); expect(await code(s, c.generateFek())).toBe('LEDGER_TAMPERED');
    s = await mk(); expect(await code(s, k, 'other-media')).toBe('LEDGER_TAMPERED');
  });
  it('a store is mandatory', async () => {
    await expect(c.beginResumableEncryption(k, 'm', undefined as any)).rejects.toThrow();
  });
});
