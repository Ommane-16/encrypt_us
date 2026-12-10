import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma.service.js';

@Injectable()
export class UsersService {
  constructor(private prisma: PrismaService) {}

  /** Directory-harvesting guard: at least 3 characters, and e-mail only matches EXACTLY (no substring listing of addresses). */
  async search(query: string, currentUserId: string) {
    query = (query || '').trim();
    if (query.length < 3) return [];
    const users = await this.prisma.user.findMany({
      where: {
        AND: [
          { id: { not: currentUserId } },
          { isActive: true },
          {
            OR: [
              { name: { contains: query, mode: 'insensitive' } },
              { username: { contains: query, mode: 'insensitive' } },
              { email: { equals: query, mode: 'insensitive' } },
            ],
          },
        ],
      },
      select: {
        id: true,
        name: true,
        username: true,
        avatarUrl: true,
        isOnline: true,
        lastSeenAt: true,
      },
      take: 20,
    });
    return users;
  }

  async getById(userId: string, requesterId?: string) {
    const user = await this.prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        name: true,
        username: true,
        email: true,
        avatarUrl: true,
        isOnline: true,
        lastSeenAt: true,
        isVerified: true,
        createdAt: true,
      },
    });
    if (!user) throw new NotFoundException('User not found');
    if (requesterId && requesterId !== userId) {
      const { email, ...safeUser } = user;
      return safeUser;
    }
    return user;
  }

  async updateMe(userId: string, body: { name?: unknown }) {
    const name = typeof body?.name === 'string' ? body.name.trim() : '';
    if (!name || name.length > 100) throw new BadRequestException('Name must be between 1 and 100 characters');
    return this.prisma.user.update({ where: { id: userId }, data: { name }, select: { id: true, name: true, username: true, email: true, avatarUrl: true } });
  }
}
