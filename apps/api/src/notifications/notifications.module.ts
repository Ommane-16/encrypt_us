import { Controller, Get, Injectable, Module, NotFoundException, Param, Post, Request, UseGuards } from '@nestjs/common'
import { AuthGuard } from '@nestjs/passport'
import { PrismaService } from '../prisma.service.js'

@Injectable()
export class NotificationsService {
  constructor(private prisma: PrismaService) {}
  async list(userId: string) {
    const [items, unread] = await Promise.all([
      this.prisma.notification.findMany({ where: { userId }, orderBy: { createdAt: 'desc' }, take: 50 }),
      this.prisma.notification.count({ where: { userId, isRead: false } }),
    ])
    return { unread, items: items.map((n: any) => ({ id: n.id, type: n.type, title: n.title, message: n.message, isRead: n.isRead, createdAt: n.createdAt, metadata: safeJson(n.metadata) })) }
  }
  async markRead(userId: string, id: string) {
    const r = await this.prisma.notification.updateMany({ where: { id, userId }, data: { isRead: true } }) // scoped by owner: no IDOR
    if (r.count === 0) throw new NotFoundException('Notification not found')
    return { read: true }
  }
  async markAllRead(userId: string) {
    const r = await this.prisma.notification.updateMany({ where: { userId, isRead: false }, data: { isRead: true } })
    return { read: r.count }
  }
}
const safeJson = (s: string | null) => { try { return s ? JSON.parse(s) : null } catch { return null } }

@Controller('notifications')
@UseGuards(AuthGuard('jwt'))
export class NotificationsController {
  constructor(private svc: NotificationsService) {}
  @Get() list(@Request() req: any) { return this.svc.list(req.user.userId) }
  @Post('read-all') readAll(@Request() req: any) { return this.svc.markAllRead(req.user.userId) }
  @Post(':id/read') read(@Request() req: any, @Param('id') id: string) { return this.svc.markRead(req.user.userId, id) }
}

@Module({ providers: [NotificationsService, PrismaService], controllers: [NotificationsController] })
export class NotificationsModule {}
