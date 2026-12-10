import { Module } from '@nestjs/common'
import { KeysService } from './keys.service.js'
import { KeysController } from './keys.controller.js'
import { PrismaService } from '../prisma.service.js'

@Module({
  providers: [KeysService, PrismaService],
  controllers: [KeysController],
  exports: [KeysService],
})
export class KeysModule {}
