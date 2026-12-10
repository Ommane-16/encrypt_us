import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common'

/** Backend enforcement of administrator access. Must run after AuthGuard('jwt'); never relies on anything the client sends. */
@Injectable()
export class AdminGuard implements CanActivate {
  canActivate(ctx: ExecutionContext) {
    const u = ctx.switchToHttp().getRequest().user
    if (!u || u.role !== 'ADMIN') throw new ForbiddenException('Administrator access required')
    return true
  }
}
