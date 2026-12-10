import { Module } from '@nestjs/common'
import { MediaService } from './media.service.js'
import { MediaE2eeService } from './media-e2ee.service.js'
import { MediaController } from './media.controller.js'
import { OrganizationsModule } from '../organizations/organizations.module.js'
import { TransferModule } from '../transfer/transfer.module.js'
import { PrismaService } from '../prisma.service.js'

@Module({
  imports: [TransferModule, OrganizationsModule],
  providers: [MediaService, MediaE2eeService, PrismaService],
  controllers: [MediaController],
  exports: [MediaService, MediaE2eeService],
})
export class MediaModule {}
