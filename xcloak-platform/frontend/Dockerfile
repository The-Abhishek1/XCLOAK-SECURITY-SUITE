FROM --platform=$BUILDPLATFORM node:20.19-alpine3.21 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

FROM --platform=$BUILDPLATFORM node:20.19-alpine3.21 AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# NEXT_PUBLIC_ vars are baked at build time — pass "true" for the demo deployment
ARG NEXT_PUBLIC_DEMO_ONLY=false
ENV NEXT_PUBLIC_DEMO_ONLY=$NEXT_PUBLIC_DEMO_ONLY
RUN mkdir -p /app/public && npm run build

# next.config.js sets output: 'standalone' — only .next/standalone +
# .next/static + public/ are needed at runtime, not the full node_modules.
FROM node:20.19-alpine3.21 AS runner
WORKDIR /app
ENV NODE_ENV=production
RUN addgroup -g 1001 -S nodejs && adduser -S nextjs -u 1001 -G nodejs

COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

USER nextjs
EXPOSE 3000
ENV PORT=3000
ENV HOSTNAME=0.0.0.0
CMD ["node", "server.js"]
