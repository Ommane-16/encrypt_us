import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The admin console is served under /admin/ on the SAME origin as the web app and the API (/api), so the httpOnly session
// cookie, CSRF token and Origin checks work exactly as for the main app. No tokens are ever stored in JS-readable storage.
export default defineConfig({
  base: '/admin/',
  plugins: [react()],
  server: { port: 3002, proxy: { '/api': { target: 'http://localhost:3000', changeOrigin: true, ws: true } } },
})
