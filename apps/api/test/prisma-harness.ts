/** Real stack: real PrismaService (Prisma Client + pg adapter) on a fresh PostgreSQL database cloned from the migrated template. */
import { Test } from '@nestjs/testing'
import type { INestApplication } from '@nestjs/common'
import { newDb } from './pg-harness'

export const dbUrl = (name: string) => `postgresql://postgres:pw@localhost:${process.env.PG_TEST_PORT}/${name}`

export async function bootRealApp(hops = '1') {
  const { name, pool } = await newDb()
  process.env.DATABASE_URL = dbUrl(name)
  process.env.CORS_ORIGINS = 'http://localhost:3001'; process.env.TRUST_PROXY_HOPS = hops; delete process.env.COOKIE_SECURE
  const { AppModule } = await import('../src/app.module.js'); const { configureApp } = await import('../src/app.setup.js')
  const mod = await Test.createTestingModule({ imports: [AppModule] }).compile() // NO provider overrides: real PrismaService
  const app: INestApplication = mod.createNestApplication(); configureApp(app); await app.init()
  const { PrismaService } = await import('../src/prisma.service.js')
  return { app, pool, prisma: app.get(PrismaService) as any, http: () => app.getHttpAdapter().getInstance() }
}

export async function bootRealServices() {
  const { name, pool } = await newDb()
  process.env.DATABASE_URL = dbUrl(name)
  const { PrismaService } = await import('../src/prisma.service.js')
  const prisma = new PrismaService(); await prisma.$connect()
  return { prisma: prisma as any, pool, close: async () => { await prisma.$disconnect(); await pool.end() } }
}
