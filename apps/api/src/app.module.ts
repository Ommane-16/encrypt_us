import { Module } from '@nestjs/common';
import { ThrottlerModule, ThrottlerGuard } from '@nestjs/throttler';
import { APP_GUARD } from '@nestjs/core';
import { AppController } from './app.controller.js';
import { AppService } from './app.service.js';
import { AuthModule } from './auth/auth.module.js';
import { UsersModule } from './users/users.module.js';
import { ConversationsModule } from './conversations/conversations.module.js';
import { MediaModule } from './media/media.module.js';
import { KeysModule } from './keys/keys.module.js';
import { CsrfGuard } from './auth/csrf.guard.js';
import { AuditModule } from './audit/audit.module.js';
import { HealthController } from './health.controller.js';
import { NotificationsModule } from './notifications/notifications.module.js';
import { TransferModule } from './transfer/transfer.module.js';
import { OrganizationsModule } from './organizations/organizations.module.js';
import { RealtimeModule } from './realtime/realtime.module.js';
import { AdminModule } from './admin/admin.module.js';
import { PrismaService } from './prisma.service.js';

@Module({
  imports: [
    ThrottlerModule.forRoot([{
      ttl: 60000,
      limit: 100,
    }]),
    AuthModule,
    UsersModule,
    ConversationsModule,
    MediaModule,
    TransferModule,
    AdminModule,
    RealtimeModule,
    OrganizationsModule,
    KeysModule,
    AuditModule,
    NotificationsModule,
  ],
  controllers: [AppController, HealthController],
  providers: [
    PrismaService,
    AppService,
    {
      provide: APP_GUARD,
      useClass: ThrottlerGuard,
    },
    {
      provide: APP_GUARD,
      useClass: CsrfGuard,
    },
  ],
})
export class AppModule {}
