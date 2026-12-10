import { Module } from '@nestjs/common'
import { RealtimeService } from './realtime.service.js'
import { AuthModule } from '../auth/auth.module.js'
import { PrismaService } from '../prisma.service.js'

@Module({ imports: [AuthModule], providers: [RealtimeService, PrismaService], exports: [RealtimeService] })
export class RealtimeModule {}
