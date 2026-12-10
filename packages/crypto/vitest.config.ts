import { defineConfig } from 'vitest/config'
// Multi-megabyte round-trip tests (and vitest's deep equality on large arrays) need more than the 5 s default.
export default defineConfig({ test: { testTimeout: 60000 } })
