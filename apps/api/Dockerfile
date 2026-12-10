# Build context is the REPOSITORY ROOT (npm workspaces: one root lockfile). NOT built/verified in the authoring sandbox (no Docker there).
# ── Stage 1: Build ─────────────────────────────────
FROM node:22-alpine AS builder
WORKDIR /app
RUN apk add --no-cache python3 make g++
COPY package.json package-lock.json .npmrc ./
COPY packages/crypto/package.json packages/crypto/
COPY packages/transfer/package.json packages/transfer/
COPY apps/api/package.json apps/api/
COPY apps/web/package.json apps/web/
COPY apps/admin/package.json apps/admin/
COPY apps/api/prisma apps/api/prisma
RUN npm ci --ignore-scripts
COPY apps/api apps/api
RUN cd apps/api && npx prisma generate && npm run build

# ── Stage 2: one-off migration job (runs with the MIGRATOR database role, then exits) ──
FROM builder AS migrator
ENV NODE_ENV=production
WORKDIR /app/apps/api
CMD ["npx", "prisma", "migrate", "deploy"]

# ── Stage 3: Production runtime (non-root, no build tools, no dev dependencies) ──
FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup -S encryptus && adduser -S encryptus -G encryptus
COPY package.json package-lock.json .npmrc ./
COPY packages/crypto/package.json packages/crypto/
COPY packages/transfer/package.json packages/transfer/
COPY apps/api/package.json apps/api/
COPY apps/web/package.json apps/web/
COPY apps/admin/package.json apps/admin/
RUN npm ci --omit=dev --ignore-scripts --workspace=backend --include-workspace-root && npm cache clean --force
# The generated Prisma client comes from the build stage (no CLI download in the runtime image).
COPY --from=builder /app/node_modules/.prisma ./node_modules/.prisma
COPY --from=builder /app/node_modules/@prisma/client ./node_modules/@prisma/client
COPY --from=builder /app/apps/api/dist ./apps/api/dist
WORKDIR /app/apps/api
RUN mkdir -p /app/storage/media /app/storage/transfer storage && chown -R encryptus:encryptus /app/storage storage
USER encryptus
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://127.0.0.1:3000/api/health/ready || exit 1
CMD ["node", "dist/main.js"]
