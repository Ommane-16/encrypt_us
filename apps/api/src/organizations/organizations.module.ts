import { Module } from '@nestjs/common'
import { OrganizationsController } from './organizations.controller.js'
import { OrganizationsService } from './organizations.service.js'
import { PrismaService } from '../prisma.service.js'

@Module({ controllers: [OrganizationsController], providers: [OrganizationsService, PrismaService], exports: [OrganizationsService] })
export class OrganizationsModule {}
