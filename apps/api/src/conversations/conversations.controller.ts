import { Controller, Get, Post, Patch, Delete, Body, Param, Query, UseGuards, Request } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { ConversationsService } from './conversations.service.js';

@Controller('conversations')
@UseGuards(AuthGuard('jwt'))
export class ConversationsController {
  constructor(private conversationsService: ConversationsService) {}

  @Post()
  async create(@Body() body: { type: string; name?: string; memberIds: string[] }, @Request() req: any) {
    return this.conversationsService.create(req.user.userId, body.type, body.name || null, body.memberIds);
  }

  @Get()
  async getAll(@Request() req: any) {
    return this.conversationsService.getAll(req.user.userId);
  }

  @Get(':id')
  async getById(@Param('id') id: string, @Request() req: any) {
    return this.conversationsService.getById(id, req.user.userId);
  }

  @Get(':id/messages')
  async getMessages(
    @Param('id') id: string,
    @Query('cursor') cursor: string,
    @Query('limit') limit: string,
    @Query('after') after: string,
    @Request() req: any,
  ) {
    return this.conversationsService.getMessages(id, req.user.userId, cursor, parseInt(limit || '50', 10), after);
  }

  @Post(':id/messages')
  async sendMessage(
    @Param('id') id: string,
    @Body() body: { type?: string; content?: string; mediaId?: string; message?: any },
    @Request() req: any,
  ) {
    return this.conversationsService.sendMessage(id, req.user.userId, body.type || 'SECURE_MEDIA', body.content, body.mediaId, body.message);
  }

  @Post(':id/read')
  async markRead(@Param('id') id: string, @Request() req: any) {
    return this.conversationsService.markRead(id, req.user.userId);
  }

  @Patch(':id/preferences')
  async preferences(@Param('id') id: string, @Body() body: { isPinned?: boolean; isMuted?: boolean }, @Request() req: any) {
    return this.conversationsService.setPreferences(id, req.user.userId, body);
  }

  @Delete(':id/messages/:messageId')
  async deleteMessage(@Param('id') id: string, @Param('messageId') messageId: string, @Request() req: any) {
    return this.conversationsService.deleteMessage(id, messageId, req.user.userId);
  }
}
