import { defineConfig } from 'vitest/config';
import tsconfigPaths from 'vite-tsconfig-paths';
import { fileURLToPath } from 'node:url';

export default defineConfig({
  // Resolves the path aliases declared in tsconfig.json, including the ones
  // added by `nest g library`.
  plugins: [tsconfigPaths()],
  resolve: {
    alias: {
      '@encryptus/crypto': fileURLToPath(new URL('../../packages/crypto/src/index.ts', import.meta.url)),
      '@encryptus/transfer': fileURLToPath(new URL('../../packages/transfer/src/index.ts', import.meta.url)),
    },
  },
  test: {
    globals: true,
    root: './',
    include: ['**/*.spec.ts'],
    exclude: ['**/node_modules/**', '**/*.pg.spec.ts'], // PostgreSQL suites run via `npm run test:pg`
  },
});
