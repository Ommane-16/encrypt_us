import { Controller, Get, ServiceUnavailableException } from '@nestjs/common'
import { SkipThrottle } from '@nestjs/throttler'
import { PrismaService } from './prisma.service.js'
import { AuditIntegrityService } from './audit/audit.module.js'

/** /api/health = liveness (process is up). /api/health/ready = readiness (database reachable; audit chain not known-broken). No details are exposed. */
@Controller('health')
@SkipThrottle()
export class HealthController {
  constructor(private prisma: PrismaService, private audit: AuditIntegrityService) {}

  @Get('ready')
  async ready() {
    try { await (this.prisma as any).$queryRawUnsafe('SELECT 1') } catch { throw new ServiceUnavailableException('database unavailable') }
    const last = this.audit.getStatus()
    if (last && !last.result.ok) throw new ServiceUnavailableException('integrity check failing')
    return { status: 'ready' }
  }
}
