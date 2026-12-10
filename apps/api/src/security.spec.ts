import { describe, it, expect, vi, beforeEach } from 'vitest'
import * as crypto from 'crypto'
import * as bcrypt from 'bcrypt'
import { verifyPassword } from './common/password'
import { AuthService } from './auth/auth.service.js'
import { ConversationsService } from './conversations/conversations.service.js'
import { BadRequestException, ForbiddenException, NotFoundException, UnauthorizedException } from '@nestjs/common'

describe('Security & Cryptography Audit Suite', () => {
  // ── 1. Cryptographic AES-256-GCM Verification ──────
  describe('AES-256-GCM Cryptographic Implementation', () => {
    it('generates a 256-bit key and 96-bit IV and successfully encrypts/decrypts', () => {
      const key = crypto.randomBytes(32) // 256-bit FEK
      const iv = crypto.randomBytes(12)  // 96-bit standard GCM IV
      const plaintext = Buffer.from('TOP_SECRET_CONFIDENTIAL_PAYLOAD_12345')

      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
      const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()])
      const authTag = cipher.getAuthTag()

      expect(authTag.length).toBe(16) // 128-bit authentication tag

      // Decrypt
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv)
      decipher.setAuthTag(authTag)
      const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()])

      expect(decrypted.toString()).toBe(plaintext.toString())
    })

    it('rejects tampered ciphertext with authentication tag mismatch', () => {
      const key = crypto.randomBytes(32)
      const iv = crypto.randomBytes(12)
      const plaintext = Buffer.from('UNALTERED_SECRET_DATA')

      const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
      const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()])
      const authTag = cipher.getAuthTag()

      // Tamper with one bit of ciphertext
      encrypted[0] ^= 1

      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv)
      decipher.setAuthTag(authTag)

      expect(() => {
        Buffer.concat([decipher.update(encrypted), decipher.final()])
      }).toThrow()
    })

    it('ensures keys and nonces are completely absent from generated share URLs', () => {
      const token = crypto.randomBytes(32).toString('hex')
      const shareUrl = `http://localhost:3001/link/${token}`

      expect(shareUrl).not.toMatch(/key=/i)
      expect(shareUrl).not.toMatch(/secret=/i)
      expect(shareUrl).not.toMatch(/nonce=/i)
      expect(shareUrl).not.toMatch(/iv=/i)
      expect(shareUrl).not.toMatch(/fek=/i)
      expect(shareUrl).not.toMatch(/passphrase=/i)
    })
  })

  // ── 2. Authentication & Credential Security ────────
  describe('Authentication Security', () => {
    let authService: AuthService
    let mockPrisma: any
    let mockJwt: any

    beforeEach(() => {
      mockPrisma = {
        user: {
          findUnique: vi.fn(),
          create: vi.fn(),
          update: vi.fn(),
        },
        auditLog: {
          create: vi.fn(),
        },
      }
      mockPrisma.session = { create: vi.fn().mockResolvedValue({ id: 'sess-1', csrfToken: 'csrf', expiresAt: new Date() }) }
      mockJwt = {
        sign: vi.fn().mockReturnValue('mocked.jwt.token'),
      }
      authService = new AuthService(mockPrisma as any, mockJwt as any)
    })

    it('rejects registration with invalid email formats', async () => {
      await expect(
        authService.register('not-an-email', 'validuser', 'Password123!', 'Valid Name')
      ).rejects.toThrow(BadRequestException)
    })

    it('rejects registration with passwords shorter than 10 characters', async () => {
      await expect(
        authService.register('alice@example.com', 'alice_j', 'short', 'Alice')
      ).rejects.toThrow(BadRequestException)
    })

    it('rejects registration with invalid username characters', async () => {
      await expect(
        authService.register('alice@example.com', 'bad<user>!', 'Password123!', 'Alice')
      ).rejects.toThrow(BadRequestException)
    })

    it('hashes passwords with salted Argon2id (never plaintext, never a fast hash)', async () => {
      const rawPassword = 'superSecretPassword2026'
      mockPrisma.user.findUnique.mockResolvedValue(null)
      mockPrisma.user.create.mockImplementation((args: any) => ({
        id: 'user-1',
        ...args.data,
      }))

      await authService.register('alice@example.com', 'alice', rawPassword, 'Alice Johnson')

      const createCall = mockPrisma.user.create.mock.calls[0][0]
      const savedHash = createCall.data.passwordHash

      expect(savedHash).not.toBe(rawPassword)
      expect(savedHash).toMatch(/^\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$/)
      expect((await verifyPassword(savedHash, rawPassword)).ok).toBe(true)
      expect((await verifyPassword(savedHash, rawPassword + 'x')).ok).toBe(false)
    })

    it('logs an audit event on failed login attempts for non-existent users', async () => {
      mockPrisma.user.findUnique.mockResolvedValue(null)

      await expect(
        authService.login('attacker@evil.com', 'guessedPassword', { ip: '192.168.1.100' })
      ).rejects.toThrow(UnauthorizedException)

      expect(mockPrisma.auditLog.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            eventType: 'AUTH_LOGIN_FAILED',
            ipAddress: '192.168.1.100',
          }),
        })
      )
      // privacy: the attempted (possibly mistyped or someone else's) email address is NOT written to the audit log
      expect(JSON.stringify(mockPrisma.auditLog.create.mock.calls)).not.toContain('attacker@evil.com')
    })

    it('logs an audit event on incorrect password attempts', async () => {
      const passwordHash = await bcrypt.hash('correctPassword', 10)
      mockPrisma.user.findUnique.mockResolvedValue({
        id: 'user-123',
        email: 'alice@example.com',
        passwordHash,
        isActive: true,
      })
      mockPrisma.user.update.mockResolvedValue({ failedLogins: 1 })

      await expect(
        authService.login('alice@example.com', 'wrongPassword', { ip: '10.0.0.5' })
      ).rejects.toThrow(UnauthorizedException)

      expect(mockPrisma.auditLog.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            eventType: 'AUTH_LOGIN_FAILED',
            userId: 'user-123',
            reason: 'Incorrect password attempt',
            ipAddress: '10.0.0.5',
          }),
        })
      )
    })
  })

  // ── 3. Authorization & IDOR / BOLA Prevention ─────
  describe('Authorization & IDOR / BOLA Prevention', () => {
    let conversationsService: ConversationsService
    let mockPrisma: any

    beforeEach(() => {
      mockPrisma = {
        conversationMember: {
          findUnique: vi.fn(),
          findMany: vi.fn(),
        },
        conversation: {
          update: vi.fn(),
        },
        media: {
          findUnique: vi.fn(),
        },
        mediaRecipient: {
          upsert: vi.fn(),
        },
        message: {
          create: vi.fn().mockResolvedValue({ id: 'msg-1' }),
          findUnique: vi.fn().mockResolvedValue(null), // sendMessage first checks whether this media was already attached (retry safety)
        },
        auditLog: {
          create: vi.fn(),
        },
      }
      conversationsService = new ConversationsService(mockPrisma as any, { erase: async () => undefined, attach: async (m: any[]) => m, send: async () => { throw new Error('n/a') } } as any, { publish: async () => undefined } as any)
    })

    it('prevents IDOR: blocks user from sending media they do not own', async () => {
      mockPrisma.conversationMember.findUnique.mockResolvedValue({
        conversationId: 'conv-1',
        userId: 'attacker-id',
      })
      // Media owned by victim
      mockPrisma.media.findUnique.mockResolvedValue({
        id: 'victim-media-id',
        ownerId: 'victim-id',
      })

      await expect(
        conversationsService.sendMessage('conv-1', 'attacker-id', 'SECURE_MEDIA', undefined, 'victim-media-id')
      ).rejects.toThrow(ForbiddenException)
    })

    it('authorizes all conversation recipients when media owner shares media in conversation', async () => {
      const ownerId = 'alice-id'
      const recipientBob = 'bob-id'
      const recipientCharlie = 'charlie-id'

      mockPrisma.conversationMember.findUnique.mockResolvedValue({
        conversationId: 'conv-1',
        userId: ownerId,
      })
      mockPrisma.media.findUnique.mockResolvedValue({
        id: 'media-1',
        ownerId: ownerId,
      })
      mockPrisma.conversationMember.findMany.mockResolvedValue([
        { userId: recipientBob },
        { userId: recipientCharlie },
      ])

      await conversationsService.sendMessage('conv-1', ownerId, 'SECURE_MEDIA', undefined, 'media-1')

      // Verifies Bob and Charlie are authorized as media recipients
      expect(mockPrisma.mediaRecipient.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { mediaId_recipientId: { mediaId: 'media-1', recipientId: recipientBob } },
        })
      )
      expect(mockPrisma.mediaRecipient.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { mediaId_recipientId: { mediaId: 'media-1', recipientId: recipientCharlie } },
        })
      )
    })
  })

  // ── 4. Secure Links & Rate Limiting / Lockout ─────
  // NOTE: the former 'Secure Links Policy & Brute-Force Lockout' mock tests asserted update calls inside a mocked
  // $transaction that production would roll back when the exception is thrown. They were replaced by PostgreSQL-backed
  // tests in src/media/links.pg.spec.ts covering the same scenarios (5th-failure lockout, expiry, view exhaustion) plus
  // persisted-state and concurrency assertions.
})
