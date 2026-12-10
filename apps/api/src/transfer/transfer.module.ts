import { Module } from '@nestjs/common'
import { TransferService } from './transfer.service.js'
import { TransferController } from './transfer.controller.js'
import { PrismaService } from '../prisma.service.js'

@Module({
  providers: [TransferService, PrismaService],
  controllers: [TransferController],
  exports: [TransferService],
})
export class TransferModule {}
