import { Injectable, Logger, Module, OnModuleDestroy, OnModuleInit } from '@nestjs/common'
import { PrismaService } from '../prisma.service.js'
import { AuditIntegrity, type ChainResult } from './audit-integrity.js'

/**
 * Periodic in-process verification (AUDIT_VERIFY_INTERVAL_MINUTES, 0 = off). A failure is logged at ERROR with the stable
 * marker AUDIT_INTEGRITY_FAILURE for log-based alerting (see docs/INCIDENT_RESPONSE.md), and exposed via getStatus().
 * Signed checkpoints are created/verified with the CLI (`node dist/audit/cli.js`) so the signing key never lives in this process.
 */
@Injectable()
export class AuditIntegrityService implements OnModuleInit, OnModuleDestroy {
  private log = new Logger('AuditIntegrity')
  private timer?: NodeJS.Timeout
  private last: { at: string; result: ChainResult } | null = null
  constructor(private prisma: PrismaService) {}

  async check(): Promise<ChainResult> {
    const result = await new AuditIntegrity((sql, p) => (this.prisma as any).$queryRawUnsafe(sql, ...p)).verifyChain()
    this.last = { at: new Date().toISOString(), result }
    if (!result.ok) this.log.error(`AUDIT_INTEGRITY_FAILURE seq=${result.badSeq ?? 'n/a'} problem="${result.problem}"`)
    return result
  }
  getStatus() { return this.last }

  onModuleInit() {
    const minutes = parseInt(process.env.AUDIT_VERIFY_INTERVAL_MINUTES || '0', 10)
    if (minutes > 0) {
      this.timer = setInterval(() => { this.check().catch((e) => this.log.error(`AUDIT_INTEGRITY_FAILURE check could not run: ${e?.message}`)) }, minutes * 60_000)
      this.timer.unref()
    }
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer) }
}

@Module({ providers: [AuditIntegrityService, PrismaService], exports: [AuditIntegrityService] })
export class AuditModule {}
