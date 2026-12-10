import { defineConfig } from 'vitest/config'
import { fileURLToPath } from 'node:url'

// Real-browser tests (Chromium via Playwright). Requires `npm run build` in apps/web first.
export default defineConfig({
  cacheDir: process.env.VITEST_CACHE_DIR || 'node_modules/.vite-browser',
  resolve: { alias: {
      '@encryptus/crypto': fileURLToPath(new URL('../../packages/crypto/src/index.ts', import.meta.url)),
      '@encryptus/transfer': fileURLToPath(new URL('../../packages/transfer/src/index.ts', import.meta.url)),
    } },
  test: { globals: true, root: './', include: ['**/*.browser-spec.ts'], testTimeout: 180000, hookTimeout: 180000, pool: 'forks', fileParallelism: false },
})
