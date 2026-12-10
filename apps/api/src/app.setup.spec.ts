import { describe, it, expect } from 'vitest'
import { productionConfigProblems } from './app.setup'

const good = { JWT_SECRET: 'q8Zr2vN5xLk0pT7mWc3YbH9sGd6FjA1eUo4iRn8Xt2Vw5Kz', DATABASE_URL: 'postgresql://encryptus_app:Zk39xQmWr7vN2pLc@db:5432/encryptus', TRUST_PROXY_HOPS: '1', COOKIE_SECURE: 'true', MFA_ENCRYPTION_KEY: 'Vf3Lq9Zx2Rm7Kc5Tn1Wd8Hb4Yg6Sj0AeUo3iPx9Qz5Nw', SMTP_URL: 'smtps://u:p@mail.example.org', APP_BASE_URL: 'https://app.example.org' } as NodeJS.ProcessEnv

describe('production configuration gate', () => {
  it('accepts a strong, explicit configuration', () => expect(productionConfigProblems(good)).toEqual([]))
  it('rejects missing, short, placeholder, low-variety and compose-default secrets', () => {
    for (const JWT_SECRET of [undefined, 'short', 'change-this-to-a-strong-secret-in-production-min-32-chars', 'CHANGE_ME_IN_PRODUCTION_CHANGE_ME_IN_PRODUCTION', 'development-secret-key-do-not-use-in-production', 'a'.repeat(64), 'abababababababababababababababababab'])
      expect(productionConfigProblems({ ...good, JWT_SECRET } as NodeJS.ProcessEnv).length, String(JWT_SECRET)).toBeGreaterThan(0)
  })
  it('rejects default database passwords and a missing database url', () => {
    expect(productionConfigProblems({ ...good, DATABASE_URL: 'postgresql://encryptus:encryptus_dev@postgres:5432/encryptus' } as NodeJS.ProcessEnv)).toContain('DATABASE_URL uses a default password')
    expect(productionConfigProblems({ ...good, DATABASE_URL: undefined } as NodeJS.ProcessEnv)).toContain('DATABASE_URL is required')
  })
  it('requires MFA key separation, a mail transport and an https base URL', () => {
    const p = (o: any) => productionConfigProblems({ ...good, ...o } as NodeJS.ProcessEnv)
    expect(p({ MFA_ENCRYPTION_KEY: undefined }).length).toBe(1); expect(p({ MFA_ENCRYPTION_KEY: good.JWT_SECRET }).length).toBe(1)
    expect(p({ SMTP_URL: undefined }).length).toBe(1); expect(p({ APP_BASE_URL: 'http://x' }).length).toBe(1)
  })
  it('rejects insecure switches and requires an explicit proxy-hop count', () => {
    const p = productionConfigProblems({ ...good, COOKIE_SECURE: 'false', ALLOW_BEARER_AUTH: 'true', TRUST_PROXY_HOPS: undefined } as NodeJS.ProcessEnv)
    expect(p).toHaveLength(3)
  })
})
