# Build context is the REPOSITORY ROOT (npm workspaces). Builds BOTH the web app and the admin console. NOT built in the authoring sandbox.
FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json .npmrc ./
COPY packages/crypto/package.json packages/crypto/
COPY packages/transfer/package.json packages/transfer/
COPY apps/api/package.json apps/api/
COPY apps/web/package.json apps/web/
COPY apps/admin/package.json apps/admin/
RUN npm ci --ignore-scripts
COPY packages packages
COPY apps/web apps/web
COPY apps/admin apps/admin
RUN cd apps/web && npm run build && cd ../admin && npm run build

# ── Production Nginx (unprivileged: runs as uid 101, listens on 8080, no root) ──
FROM nginxinc/nginx-unprivileged:stable-alpine AS runner
COPY --from=builder /app/apps/web/dist /usr/share/nginx/html
COPY --from=builder /app/apps/admin/dist /usr/share/nginx/html/admin
COPY apps/web/nginx.conf /etc/nginx/conf.d/default.conf
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:8080/ || exit 1
CMD ["nginx", "-g", "daemon off;"]
