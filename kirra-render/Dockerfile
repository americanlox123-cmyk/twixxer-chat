FROM node:22-bookworm-slim
WORKDIR /app
COPY --chown=node:node package.json package-lock.json ./
RUN npm ci --omit=dev
COPY --chown=node:node server.js browser-session.js cleanup-enc1.sql ./
COPY --chown=node:node public ./public
USER node
ENV NODE_ENV=production PORT=7860
EXPOSE 7860
CMD ["node", "server.js"]
