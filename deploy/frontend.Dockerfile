FROM node:22-alpine

ENV NODE_ENV=production
WORKDIR /app

COPY backend/package*.json ./
RUN npm ci --omit=dev

COPY --chown=node:node backend/server.js backend/security.js ./
COPY --chown=node:node frontend/ ./public/

USER node
EXPOSE 8080
CMD ["node", "server.js"]
