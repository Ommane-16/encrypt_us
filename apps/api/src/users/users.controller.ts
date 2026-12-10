import { Controller, Get, Patch, Body, Query, Param, UseGuards, Request } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';
import { UsersService } from './users.service.js';

@Controller('users')
@UseGuards(AuthGuard('jwt'))
export class UsersController {
  constructor(private usersService: UsersService) {}

  @Get('search')
  async search(@Query('q') query: string, @Request() req: any) {
    return this.usersService.search(query || '', req.user.userId);
  }

  @Patch('me')
  async updateMe(@Body() body: { name?: string }, @Request() req: any) {
    return this.usersService.updateMe(req.user.userId, body);
  }

  @Get(':id')
  async getUser(@Param('id') id: string, @Request() req: any) {
    return this.usersService.getById(id, req.user?.userId);
  }
}
