import { Injectable, NotFoundException, ForbiddenException, BadRequestException } from '@nestjs/common';
import { PrismaService } from '../prisma.service.js';
import { SecureMessagesService, messageInclude } from './secure-messages.service.js';
import { RealtimeService } from '../realtime/realtime.service.js';

@Injectable()
export class ConversationsService {
  constructor(private prisma: PrismaService, private secure: SecureMessagesService, private rt: RealtimeService) {}

  async create(creatorId: string, type: string, name: string | null, memberIds: string[]) {
    // Organization conversations are created only through /organizations/:id/conversations (tenant-checked).
    if (type !== 'DIRECT' && type !== 'GROUP') throw new BadRequestException('type must be DIRECT or GROUP')
    if (!Array.isArray(memberIds) || memberIds.length > 200 || memberIds.some((m) => typeof m !== 'string' || !/^[0-9a-f-]{36}$/i.test(m))) throw new BadRequestException('memberIds must be an array of user ids')
    if (type === 'DIRECT' && memberIds.length !== 1) throw new BadRequestException('A direct conversation needs exactly one other member')
    // For DIRECT conversations, check if one already exists
    if (type === 'DIRECT' && memberIds.length === 1) {
      const existing = await this.prisma.conversation.findFirst({
        where: {
          type: 'DIRECT',
          AND: [
            { members: { some: { userId: creatorId } } },
            { members: { some: { userId: memberIds[0] } } },
          ],
        },
        include: {
          members: { include: { user: { select: { id: true, name: true, username: true, avatarUrl: true, isOnline: true } } } },
        },
      });
      if (existing) return existing;
    }

    const allMembers = [creatorId, ...memberIds.filter(id => id !== creatorId)];

    const conversation = await this.prisma.conversation.create({
      data: {
        type,
        name: type === 'DIRECT' ? null : name,
        members: {
          create: allMembers.map((userId, index) => ({
            userId,
            role: index === 0 ? 'ADMIN' : 'MEMBER',
          })),
        },
      },
      include: {
        members: { include: { user: { select: { id: true, name: true, username: true, avatarUrl: true, isOnline: true } } } },
      },
    });

    return conversation;
  }

  async getAll(userId: string) {
    const conversations = await this.prisma.conversation.findMany({
      where: {
        members: { some: { userId } },
        isArchived: false,
      },
      include: {
        members: { include: { user: { select: { id: true, name: true, username: true, avatarUrl: true, isOnline: true, lastSeenAt: true } } } },
        messages: {
          orderBy: { createdAt: 'desc' },
          take: 1,
          select: { id: true, content: true, type: true, createdAt: true, isDeleted: true, sender: { select: { id: true, name: true } } },
        },
      },
      orderBy: { updatedAt: 'desc' },
    });

    // Unread = other people's non-deleted messages newer than my lastReadAt. Pin/mute are per member, never shared.
    return Promise.all(conversations.map(async (conv: any) => {
      const me = conv.members.find((m: any) => m.userId === userId);
      const unreadCount = await this.prisma.message.count({
        where: { conversationId: conv.id, senderId: { not: userId }, isDeleted: false, createdAt: { gt: me?.lastReadAt ?? new Date(0) } },
      });
      const last = conv.messages[0] || null;
      return {
        ...conv,
        lastMessage: last && last.isDeleted ? { ...last, content: null } : last,
        unreadCount,
        isPinned: !!me?.isPinned,
        isMuted: !!me?.isMuted,
        messages: undefined,
      };
    }));
  }

  private async requireMember(conversationId: string, userId: string) {
    const m = await this.prisma.conversationMember.findUnique({ where: { conversationId_userId: { conversationId, userId } } });
    if (!m) throw new ForbiddenException('Not a member of this conversation');
    return m;
  }

  async markRead(conversationId: string, userId: string) {
    await this.requireMember(conversationId, userId);
    await this.prisma.conversationMember.update({ where: { conversationId_userId: { conversationId, userId } }, data: { lastReadAt: new Date() } });
    return { read: true };
  }

  async setPreferences(conversationId: string, userId: string, body: { isPinned?: unknown; isMuted?: unknown }) {
    await this.requireMember(conversationId, userId);
    const data: { isPinned?: boolean; isMuted?: boolean } = {};
    for (const k of ['isPinned', 'isMuted'] as const) {
      if (body?.[k] !== undefined) { if (typeof body[k] !== 'boolean') throw new BadRequestException(`${k} must be a boolean`); data[k] = body[k] as boolean; }
    }
    if (!Object.keys(data).length) throw new BadRequestException('Nothing to update');
    await this.prisma.conversationMember.update({ where: { conversationId_userId: { conversationId, userId } }, data });
    return data;
  }

  /** Soft delete by the sender only. Text is erased; attached media is NOT deleted (use DELETE /media/:id). */
  async deleteMessage(conversationId: string, messageId: string, userId: string) {
    await this.requireMember(conversationId, userId);
    const msg = await this.prisma.message.findUnique({ where: { id: messageId } });
    if (!msg || msg.conversationId !== conversationId) throw new NotFoundException('Message not found');
    if (msg.senderId !== userId) throw new ForbiddenException('Only the sender can delete a message');
    if (!msg.isDeleted) {
      await this.prisma.$transaction(async (tx: any) => { await this.secure.erase(tx, messageId) });
      await this.prisma.auditLog.create({ data: { eventType: 'MESSAGE_DELETED', userId, mediaId: msg.mediaId, reason: `message=${messageId}` } });
      await this.rt.publish(conversationId, { t: 'message.deleted', conversationId, messageId }).catch(() => undefined);
    }
    return { deleted: true };
  }

  /** `cursor` pages backwards (older); `after` returns messages NEWER than that message id, oldest first (reconnect sync). */
  async getMessages(conversationId: string, userId: string, cursor?: string, limit = 50, after?: string) {
    const member = await this.prisma.conversationMember.findUnique({ where: { conversationId_userId: { conversationId, userId } } });
    if (!member) throw new ForbiddenException('Not a member of this conversation');
    limit = Math.min(Math.max(Number.isFinite(limit) ? limit : 50, 1), 200);
    const include = { ...messageInclude, replyTo: { select: { id: true, sender: { select: { id: true, name: true } } } } };
    if (after) {
      const ref = await this.prisma.message.findFirst({ where: { id: after, conversationId }, select: { createdAt: true } });
      if (!ref) throw new NotFoundException('Unknown sync point');
      const newer = await this.prisma.message.findMany({ where: { conversationId, isDeleted: false, createdAt: { gt: ref.createdAt } }, orderBy: { createdAt: 'asc' }, take: limit, include });
      return this.secure.attach(newer, userId);
    }
    const messages = await this.prisma.message.findMany({
      where: { conversationId, isDeleted: false },
      orderBy: { createdAt: 'desc' }, take: limit, ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}), include,
    });
    return this.secure.attach(messages.reverse(), userId);
  }

  async sendMessage(conversationId: string, senderId: string, type: string, content?: string, mediaId?: string, secureMessage?: any) {
    if (type === 'SECURE_TEXT') return this.secure.send(senderId, conversationId, secureMessage);
    // Plaintext chat is not accepted: text must be end-to-end encrypted (SECURE_TEXT). Only SECURE_MEDIA remains, and it carries no text.
    if (type !== 'SECURE_MEDIA' || content) throw new BadRequestException({ code: 'PLAINTEXT_DISABLED', message: 'Messages must be end-to-end encrypted (type SECURE_TEXT)' });
    // Verify membership
    const member = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId: senderId } },
    });
    if (!member) throw new ForbiddenException('Not a member of this conversation');

    // If mediaId is provided, prevent IDOR/BOLA and authorize conversation members
    if (mediaId) {
      const media = await this.prisma.media.findUnique({ where: { id: mediaId } });
      if (!media) throw new NotFoundException('Media not found');
      if (media.ownerId !== senderId) {
        throw new ForbiddenException('You can only attach media that you own');
      }

      // Retry-safe: if an earlier attempt already created this message (e.g. the response was lost), return it unchanged.
      const already = await this.prisma.message.findUnique({
        where: { mediaId },
        include: {
          sender: { select: { id: true, name: true, username: true, avatarUrl: true } },
          media: { select: { id: true, filename: true, mimeType: true, fileSize: true, encryptionAlgorithm: true, encryptionVersion: true } },
        },
      });
      if (already) {
        if (already.senderId === senderId && already.conversationId === conversationId) return already;
        throw new ForbiddenException('This media is already attached to another conversation');
      }

      if (media.encryptionVersion === 1) {
        // Recipient-side encrypted media: access exists ONLY for users who hold a server-stored envelope (created by the
        // sender at upload time). Never auto-grant by membership, and never attach media shared with outsiders.
        const envelopes = await this.prisma.mediaKeyEnvelope.findMany({
          where: { mediaId, status: 'ACTIVE', recipientId: { not: senderId } },
          select: { recipientId: true },
        });
        const members = await this.prisma.conversationMember.findMany({ where: { conversationId }, select: { userId: true } });
        const memberIds = new Set(members.map((m: any) => m.userId));
        const envelopeRecipients = new Set(envelopes.map((e: any) => e.recipientId));
        if (envelopeRecipients.size === 0) {
          throw new ForbiddenException('This media has no recipients with key envelopes');
        }
        for (const rid of envelopeRecipients) {
          if (!memberIds.has(rid as string)) throw new ForbiddenException('Media is shared with users outside this conversation');
        }
      } else {
        // LEGACY (server-key) media: authorize all other members of this conversation as recipients
        const otherMembers = await this.prisma.conversationMember.findMany({
          where: { conversationId, userId: { not: senderId } },
        });

        for (const m of otherMembers) {
          await this.prisma.mediaRecipient.upsert({
            where: { mediaId_recipientId: { mediaId, recipientId: m.userId } },
            update: { isRevoked: false },
            create: { mediaId, recipientId: m.userId },
          });
        }
      }

      await this.prisma.auditLog.create({
        data: {
          eventType: 'MEDIA_SHARED',
          userId: senderId,
          mediaId,
          reason: `Media shared in conversation ${conversationId}${media.encryptionVersion === 1 ? ' (e2ee)' : ' (legacy server-key)'}`,
        },
      });
    }

    const message = await this.prisma.message.create({
      data: {
        conversationId,
        senderId,
        type,
        content,
        mediaId,
      },
      include: {
        sender: { select: { id: true, name: true, username: true, avatarUrl: true } },
        media: { select: { id: true, filename: true, mimeType: true, fileSize: true, encryptionAlgorithm: true, encryptionVersion: true } },
      },
    });

    await this.prisma.conversation.update({ where: { id: conversationId }, data: { updatedAt: new Date() } });
    await this.rt.publish(conversationId, { t: 'message.new', conversationId, messageId: message.id, senderId, createdAt: new Date(message.createdAt ?? Date.now()).toISOString() }).catch(() => undefined);

    return message;
  }

  async getById(conversationId: string, userId: string) {
    const member = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId } },
    });
    if (!member) throw new ForbiddenException('Not a member of this conversation');

    return this.prisma.conversation.findUnique({
      where: { id: conversationId },
      include: {
        members: { include: { user: { select: { id: true, name: true, username: true, avatarUrl: true, isOnline: true, lastSeenAt: true } } } },
      },
    });
  }
}
