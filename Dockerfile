FROM node:22-alpine

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev --no-audit --no-fund

COPY . .

ENV NODE_ENV=production
ENV PORT=4177

RUN mkdir -p /data && chown -R node:node /data

USER node
EXPOSE 4177

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -qO- http://localhost:4177/api/health || exit 1

CMD ["node", "src/server.js"]
