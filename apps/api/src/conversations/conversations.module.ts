import { Module } from '@nestjs/common';
import { ConversationsService } from './conversations.service.js';
import { ConversationsController } from './conversations.controller.js';
import { SecureMessagesService } from './secure-messages.service.js';
import { MediaModule } from '../media/media.module.js';
import { RealtimeModule } from '../realtime/realtime.module.js';
import { PrismaService } from '../prisma.service.js';

@Module({
  imports: [MediaModule, RealtimeModule],
  providers: [ConversationsService, SecureMessagesService, PrismaService],
  controllers: [ConversationsController],
  exports: [ConversationsService, SecureMessagesService],
})
export class ConversationsModule {}
