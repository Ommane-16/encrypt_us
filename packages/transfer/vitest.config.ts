import { defineConfig } from 'vitest/config'
import { fileURLToPath } from 'node:url'

export default defineConfig({
  resolve: { alias: { '@encryptus/crypto': fileURLToPath(new URL('../crypto/src/index.ts', import.meta.url)) } },
  test: { globals: true, include: ['test/**/*.test.ts'], testTimeout: 120000 },
})
