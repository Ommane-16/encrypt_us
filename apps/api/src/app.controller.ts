import { Controller, Get } from '@nestjs/common';
import { AppService } from './app.service.js';

@Controller()
export class AppController {
  constructor(private readonly appService: AppService) {}

  @Get()
  getHello(): string {
    return this.appService.getHello();
  }

  @Get('health')
  getHealth() {
    return {
      status: 'ok',
      service: 'encryptus-api',
      version: '1.0.0-rc',
      uptime: process.uptime(),
      timestamp: new Date().toISOString(),
    };
  }
}
