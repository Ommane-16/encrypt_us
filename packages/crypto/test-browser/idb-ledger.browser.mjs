// Real-Chromium test of IndexedDbLedgerStore + beginResumableEncryption (real IndexedDB, real reload).
// Run: node test-browser/idb-ledger.browser.mjs   (needs `tsc` and Playwright's Chromium; hash-wasm is stubbed: Argon2id is not used here)
import { createRequire } from 'node:module';
const { chromium } = createRequire(import.meta.url)('playwright');
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const here = dirname(fileURLToPath(import.meta.url)), out = mkdtempSync(join(tmpdir(), 'idbl-'));
try { execFileSync('tsc', ['-p', join(here, '../tsconfig.json'), '--noEmit', 'false', '--outDir', out, '--rootDir', join(here, '../src')], { stdio: 'ignore' }); }
catch { /* tsc emits even on type errors (e.g. hash-wasm types missing offline); fail below if nothing was emitted */ }
if (!existsSync(join(out, 'index.js'))) { console.error('tsc emitted nothing'); process.exit(2); }
const ORIGIN = 'https://ledger.test';
const results = []; const ok = (n, c, extra = '') => { results.push([n, !!c]); console.log(`${c ? 'PASS' : 'FAIL'}  ${n} ${extra}`); };
const browser = await chromium.launch(); const ctx = await browser.newContext();
await ctx.route(`${ORIGIN}/**`, (route) => {
  const u = new URL(route.request().url()); let p = u.pathname;
  if (p === '/') return route.fulfill({ contentType: 'text/html', body: `<!doctype html><script type="importmap">{"imports":{"hash-wasm":"/stub.js"}}</script><body>t</body>` });
  if (p === '/stub.js') return route.fulfill({ contentType: 'text/javascript', body: 'export const argon2id=()=>{throw new Error("not used")}' });
  if (!/\.js$/.test(p)) p += '.js';
  const f = join(out, p.replace(/^\/(src\/)?/, ''));
  return existsSync(f) ? route.fulfill({ contentType: 'text/javascript', body: readFileSync(f, 'utf8') }) : route.fulfill({ status: 404, body: '' });
});
const page = await ctx.newPage(); await page.goto(ORIGIN + '/');
const lib = `await import('/index.js')`;

// 1. basic append/readAll + position enforcement
ok('append/readAll round-trip and ordering', await page.evaluate(async () => {
  const c = await import('/index.js'); const s = new c.IndexedDbLedgerStore('basic'); await s.clear();
  await s.append({ kind: 'header', v: 1, mediaId: 'basic', noncePrefix: 'AAAAAAAAAAA=', mac: 'm0' });
  await s.append({ kind: 'chunk', index: 0, ledger: 'a:0', ciphertextSha256: 'c0', mac: 'm1' });
  await s.append({ kind: 'chunk', index: 1, ledger: 'b:1', ciphertextSha256: 'c1', mac: 'm2' });
  const r = await s.readAll(); return r.length === 3 && r[0].kind === 'header' && r[1].index === 0 && r[2].index === 1;
}));
ok('position conflict (duplicate / gap / second header) is rejected, nothing overwritten', await page.evaluate(async () => {
  const c = await import('/index.js'); const s = new c.IndexedDbLedgerStore('basic'); const codes = [];
  for (const rec of [{ kind: 'chunk', index: 1, ledger: 'EVIL', ciphertextSha256: 'x', mac: 'x' }, { kind: 'chunk', index: 9, ledger: 'x', ciphertextSha256: 'x', mac: 'x' }, { kind: 'header', v: 1, mediaId: 'basic', noncePrefix: 'x', mac: 'x' }]) {
    try { await s.append(rec); codes.push('accepted'); } catch (e) { codes.push(e.code ?? 'err'); }
  }
  const r = await s.readAll(); return codes.every((x) => x === 'LEDGER_STORE_FAILED') && r.length === 3 && r[2].ledger === 'b:1';
}));
ok('two concurrent writers: exactly one wins the slot', await page.evaluate(async () => {
  const c = await import('/index.js'); const a = new c.IndexedDbLedgerStore('race'), b = new c.IndexedDbLedgerStore('race'); await a.clear();
  const h = { kind: 'header', v: 1, mediaId: 'race', noncePrefix: 'p', mac: 'm' };
  const res = await Promise.allSettled([a.append(h), b.append(h)]);
  return res.filter((x) => x.status === 'fulfilled').length === 1 && (await a.readAll()).length === 1;
}));
ok('ledgers are isolated per mediaId; clear() removes only that upload', await page.evaluate(async () => {
  const c = await import('/index.js'); const x = new c.IndexedDbLedgerStore('iso-x'), y = new c.IndexedDbLedgerStore('iso-y'); await x.clear(); await y.clear();
  await x.append({ kind: 'header', v: 1, mediaId: 'iso-x', noncePrefix: 'p', mac: 'm' }); await y.append({ kind: 'header', v: 1, mediaId: 'iso-y', noncePrefix: 'p', mac: 'm' });
  await x.clear(); return (await x.readAll()).length === 0 && (await y.readAll()).length === 1;
}));

// 2. THE reload scenario: start upload, kill the page mid-way, reload, resume from IndexedDB, finish, decrypt.
const FEK = await page.evaluate(async () => { const c = await import('/index.js'); const k = c.generateFek(); sessionStorage.setItem('fek', c.b64(k)); return c.b64(k); });
await page.evaluate(async () => {
  const c = await import('/index.js'); const k = c.unb64(sessionStorage.getItem('fek'));
  const CS = c.CHUNK_SIZE; const d = new Uint8Array(4 * CS + 123); for (let i = 0; i < d.length; i += 65536) crypto.getRandomValues(d.subarray(i, Math.min(d.length, i + 65536)));
  window.__d = d;
  const s = new c.IndexedDbLedgerStore('reload'); await s.clear();
  const b = await c.beginResumableEncryption(k, 'reload', s);
  const w = b.stream.writable.getWriter(), r = b.stream.readable.getReader(); const got = [];
  const rd = (async () => { try { for (;;) { const x = await r.read(); if (x.done) break; got.push(x.value); } } catch {} })();
  await w.write(d.subarray(0, 3 * CS + 1)); await new Promise((z) => setTimeout(z, 300));
  sessionStorage.setItem('got', JSON.stringify(got.slice(0, 3).map((x) => c.b64(x)))); // transport delivered prefix + chunks 0,1; server acked 2 chunks
});
// Simulated crash: new page in same profile (fresh JS heap, same IndexedDB) -- plus a true reload of the first page
await page.reload();
const reloaded = await page.evaluate(async () => {
  const c = await import('/index.js'); const k = c.unb64(sessionStorage.getItem('fek')); const CS = c.CHUNK_SIZE;
  const s = new c.IndexedDbLedgerStore('reload'); const persisted = (await s.readAll()).length;
  // the plaintext after a reload: the user re-selects THE SAME file (we regenerate nothing: stored copy is gone with the heap), so re-read from sessionStorage is impossible;
  // use a deterministic regeneration instead: here we test BOTH identical and changed sources.
  return { persisted, hasHeader: persisted > 0 };
});
ok('ledger records survive a real page reload (durable commit)', reloaded.persisted >= 1 + 3, `(records=${reloaded.persisted})`);
// For source-identity, regenerate the same bytes from a seed in a fresh page.
const outcome = await page.evaluate(async () => {
  const c = await import('/index.js'); const CS = c.CHUNK_SIZE; const k = c.unb64(sessionStorage.getItem('fek'));
  const s0 = new c.IndexedDbLedgerStore('seeded'); await s0.clear();
  const seeded = (n) => { const d = new Uint8Array(n); let x = 12345; for (let i = 0; i < n; i++) { x = (x * 1664525 + 1013904223) >>> 0; d[i] = x >>> 24; } return d; };
  const data = seeded(4 * CS + 123);
  const run = async (stream, input) => { const w = stream.writable.getWriter(), r = stream.readable.getReader(); const out = []; let err;
    const wr = (async () => { try { for (let o = 0; o < input.length; o += 100003) await w.write(input.subarray(o, o + 100003)); await w.close(); } catch {} })();
    try { for (;;) { const x = await r.read(); if (x.done) break; out.push(x.value); } } catch (e) { err = e; } await wr; return { out, err }; };
  const cat = (p) => { const o = new Uint8Array(p.reduce((a, x) => a + x.length, 0)); let q = 0; for (const x of p) { o.set(x, q); q += x.length; } return o; };
  // attempt 1: seal 3+ chunks then abort
  const b1 = await c.beginResumableEncryption(k, 'seeded', s0); const w = b1.stream.writable.getWriter(), r = b1.stream.readable.getReader(); const got = [];
  const rd = (async () => { try { for (;;) { const x = await r.read(); if (x.done) break; got.push(x.value); } } catch {} })();
  await w.write(data.subarray(0, 3 * CS + 1)); await new Promise((z) => setTimeout(z, 300)); await w.abort(new Error('tab killed')); await rd; s0.close();
  return { got: got.slice(0, 3).map(c.b64), len: data.length };
});
await page.reload(); // reload between the crash and the resume
const resumed = await page.evaluate(async ({ got, len }) => {
  const c = await import('/index.js'); const CS = c.CHUNK_SIZE; const k = c.unb64(sessionStorage.getItem('fek'));
  const seeded = (n) => { const d = new Uint8Array(n); let x = 12345; for (let i = 0; i < n; i++) { x = (x * 1664525 + 1013904223) >>> 0; d[i] = x >>> 24; } return d; };
  const run = async (stream, input) => { const w = stream.writable.getWriter(), r = stream.readable.getReader(); const out = []; let err;
    const wr = (async () => { try { for (let o = 0; o < input.length; o += 100003) await w.write(input.subarray(o, o + 100003)); await w.close(); } catch {} })();
    try { for (;;) { const x = await r.read(); if (x.done) break; out.push(x.value); } } catch (e) { err = e; } await wr; return { out, err }; };
  const cat = (p) => { const o = new Uint8Array(p.reduce((a, x) => a + x.length, 0)); let q = 0; for (const x of p) { o.set(x, q); q += x.length; } return o; };
  const data = seeded(len), s = new c.IndexedDbLedgerStore('seeded');
  const recs = (await s.readAll()).length;
  // (a) missing-ledger protection: a fresh ledger id with acked>0 must refuse
  const miss = await c.beginResumableEncryption(k, 'seeded-nothing', new c.IndexedDbLedgerStore('seeded-nothing'), { serverAckedChunks: 2 }).catch((e) => e.code);
  // (b) changed source after reload is refused
  const changed = data.slice(); changed[CS + 5] ^= 1;
  const bc = await c.beginResumableEncryption(k, 'seeded', s, { serverAckedChunks: 1 });
  const rc = await run(bc.stream, changed.subarray(CS));
  // (c) identical source after reload resumes and the assembled ciphertext decrypts to the original
  const b2 = await c.beginResumableEncryption(k, 'seeded', s, { serverAckedChunks: 2 });
  const tail = await run(b2.stream, data.subarray(2 * CS));
  const assembled = cat([c.unb64(got[0]), c.unb64(got[1]), c.unb64(got[2]), ...tail.out]);
  const plain = await c.decryptFile(assembled, k, 'seeded');
  await s.clear();
  return { recs, miss, changedCode: rc.err?.code, resumedFlag: b2.resumed, tailErr: tail.err?.message, same: plain.length === data.length && plain.every((v, i) => v === data[i]), cleared: (await s.readAll()).length };
}, outcome);
ok('after reload: missing ledger + acknowledged chunks refuses to resume', resumed.miss === 'LEDGER_BEHIND', `(${resumed.miss})`);
ok('after reload: changed source file is refused (NONCE_REUSE_RISK)', resumed.changedCode === 'NONCE_REUSE_RISK', `(${resumed.changedCode})`);
ok('after reload: identical source resumes from IndexedDB and decrypts to the original', resumed.resumedFlag && resumed.same && !resumed.tailErr, `(ledger records on resume=${resumed.recs})`);
ok('clear() after completion leaves no ledger', resumed.cleared === 0);
await browser.close();
const failed = results.filter(([, p]) => !p).length; console.log(`\n${results.length - failed}/${results.length} passed`); process.exit(failed ? 1 : 0);
