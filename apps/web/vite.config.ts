import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath } from 'node:url'

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@encryptus/crypto': fileURLToPath(new URL('../../packages/crypto/src/index.ts', import.meta.url)),
      '@encryptus/transfer': fileURLToPath(new URL('../../packages/transfer/src/index.ts', import.meta.url)),
    },
  },
  server: {
    port: 3001,
    fs: { allow: ['../..'] }, // the shared packages/crypto module lives outside this app
    proxy: {
      '/api': {
        target: 'http://localhost:3000',
        changeOrigin: true,
        ws: true, // /api/ws (real-time events)
      },
    },
  },
})
