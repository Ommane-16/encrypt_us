import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { PassportModule } from '@nestjs/passport';
import { AuthService } from './auth.service.js';
import { AuthController } from './auth.controller.js';
import { JwtStrategy } from './jwt.strategy.js';
import { PrismaService } from '../prisma.service.js';
import { CsrfGuard } from './csrf.guard.js';
import { AccountSecurityService } from './account-security.service.js';
import { Mailer } from './mailer.js';

@Module({
  imports: [
    PassportModule.register({ defaultStrategy: 'jwt' }),
    JwtModule.registerAsync({
      useFactory: () => {
        const secret = process.env.JWT_SECRET;
        // In production this is already validated in main.ts before NestFactory.create().
        // The fallback here is intentionally rejected in production by that pre-flight check.
        // In development the well-known placeholder is acceptable.
        if (process.env.NODE_ENV === 'production' && (!secret || secret.length < 32)) {
          throw new Error('FATAL: JWT_SECRET must be set and >= 32 chars in production');
        }
        return {
          secret: secret || 'development-secret-key-do-not-use-in-production',
          signOptions: { expiresIn: '12h' }, // overridden per token to the session's absolute lifetime
        };
      },
    }),
  ],
  providers: [AuthService, AccountSecurityService, Mailer, JwtStrategy, PrismaService, CsrfGuard],
  controllers: [AuthController],
  exports: [AuthService, CsrfGuard, Mailer, JwtModule],
})
export class AuthModule {}
