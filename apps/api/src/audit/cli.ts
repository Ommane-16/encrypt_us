/* Audit integrity CLI.   node dist/audit/cli.js <verify | checkpoint | verify-checkpoints | export [fromSeq]>
 *   AUDIT_SIGNING_KEY_FILE   Ed25519 private key (PKCS#8 PEM) - keep OFF the application host where possible
 *   AUDIT_PUBLIC_KEY_FILE    matching public key (SPKI PEM)
 *   AUDIT_CHECKPOINT_FILE    append-only JSONL file; ship/replicate it to storage the database admin cannot modify
 *   AUDIT_TRUSTED_KEYS_DIR   directory of *.pem public keys trusted for verification (old keys stay for history)
 * Exit codes: 0 ok, 2 integrity failure, 1 usage/runtime error. */
import { PrismaClient } from '@prisma/client'
import * as fs from 'fs'
import * as path from 'path'
import { AuditIntegrity, keyIdOf, type Checkpoint } from './audit-integrity.js'

const need = (n: string) => { const v = process.env[n]; if (!v) { console.error(`Missing ${n}`); process.exit(1) } return v }
const readCheckpoints = (f: string): Checkpoint[] => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [])

async function main() {
  const prisma = new PrismaClient()
  const ai = new AuditIntegrity((sql, p) => (prisma as any).$queryRawUnsafe(sql, ...p))
  const cmd = process.argv[2]
  try {
    if (cmd === 'verify') {
      const r = await ai.verifyChain(); console.log(JSON.stringify(r)); process.exit(r.ok ? 0 : 2)
    } else if (cmd === 'checkpoint') {
      const file = need('AUDIT_CHECKPOINT_FILE'), prev = readCheckpoints(file).at(-1)
      const cp = await ai.createCheckpoint({ privateKeyPem: fs.readFileSync(need('AUDIT_SIGNING_KEY_FILE'), 'utf8'), publicKeyPem: fs.readFileSync(need('AUDIT_PUBLIC_KEY_FILE'), 'utf8') }, prev)
      const fd = fs.openSync(file, 'a'); fs.writeSync(fd, JSON.stringify(cp) + '\n'); fs.fsyncSync(fd); fs.closeSync(fd)
      console.log(JSON.stringify(cp))
    } else if (cmd === 'verify-checkpoints') {
      const dir = need('AUDIT_TRUSTED_KEYS_DIR')
      const trusted: Record<string, string> = {}
      for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.pem'))) { const pem = fs.readFileSync(path.join(dir, f), 'utf8'); trusted[keyIdOf(pem)] = pem }
      const chain = await ai.verifyChain(), cps = await ai.verifyCheckpoints(readCheckpoints(need('AUDIT_CHECKPOINT_FILE')), trusted)
      console.log(JSON.stringify({ chain, checkpoints: cps })); process.exit(chain.ok && cps.ok ? 0 : 2)
    } else if (cmd === 'export') {
      const from = parseInt(process.argv[3] || '1', 10)
      const rows = await (prisma as any).$queryRawUnsafe(`SELECT seq::text, id, "eventType", "userId", "mediaId", "deviceId", "sessionId", reason, "ipAddress", "timestamp", "previousEventHash", "eventHash" FROM "AuditLog" WHERE seq >= $1 ORDER BY seq`, from)
      for (const r of rows) console.log(JSON.stringify(r))
    } else { console.error('usage: verify | checkpoint | verify-checkpoints | export [fromSeq]'); process.exit(1) }
  } finally { await prisma.$disconnect() }
}
main().catch((e) => { console.error(e?.message || e); process.exit(1) })
