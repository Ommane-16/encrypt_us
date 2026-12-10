// Test helpers served to the page: a LAZY deterministic file source (no memory held) and a streaming verifier sink.
const B = 65536;
export function block(i, seed) { const a = new Uint32Array(B / 4); let x = ((Math.imul(i + 1, 2654435761) ^ seed) >>> 0) || 1; for (let j = 0; j < a.length; j++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; a[j] = x; } return new Uint8Array(a.buffer); }
export function makeSource(size, seed, edits = {}) {
  const gen = (start, end) => { let pos = start; return new ReadableStream({ pull(ctl) { if (pos >= end) return ctl.close(); const bi = Math.floor(pos / B), off = pos - bi * B, n = Math.min(B - off, end - pos); const out = block(bi, seed).subarray(off, off + n).slice(); for (const [o, v] of Object.entries(edits)) { const q = Number(o); if (q >= pos && q < pos + n) out[q - pos] ^= v; } ctl.enqueue(out); pos += n; } }); };
  const mk = (s, e) => ({ size: e - s, stream: () => gen(s, e), arrayBuffer: () => new Response(gen(s, e)).arrayBuffer(), slice: (a, b = e - s) => mk(s + a, Math.min(e, s + b)) });
  return mk(0, size);
}
export function makeVerifier(size, seed) {
  let pos = 0, bad = 0, committed = false, aborted = false;
  return { sink: {
    async write(c) { let o = 0; while (o < c.length) { const p = pos + o, bi = Math.floor(p / B), off = p - bi * B, n = Math.min(B - off, c.length - o); if (p + n > size) { bad++; break; } const b = block(bi, seed); for (let j = 0; j < n; j++) if (c[o + j] !== b[off + j]) bad++; o += n; } pos += c.length; },
    async commit() { committed = true; }, async abort() { aborted = true; } }, state: () => ({ pos, bad, committed, aborted }) };
}
