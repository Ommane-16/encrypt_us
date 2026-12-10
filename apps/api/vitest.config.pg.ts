import { defineConfig } from 'vitest/config'
import { fileURLToPath } from 'node:url'

// Real PostgreSQL integration tests (embedded server, real migrations, real concurrent connections).
// Run: npm run test:pg   (PostgreSQL refuses to run as root; run as a normal user.)
export default defineConfig({
  cacheDir: process.env.VITEST_CACHE_DIR || 'node_modules/.vite-pg',
  resolve: { alias: {
      '@encryptus/crypto': fileURLToPath(new URL('../../packages/crypto/src/index.ts', import.meta.url)),
      '@encryptus/transfer': fileURLToPath(new URL('../../packages/transfer/src/index.ts', import.meta.url)),
    } },
  test: {
    globals: true,
    root: './',
    include: ['**/*.pg.spec.ts'],
    globalSetup: ['./test/pg-global-setup.ts'],
    testTimeout: 60000,
    hookTimeout: 120000,
    pool: 'forks',
    fileParallelism: false,
  },
})
