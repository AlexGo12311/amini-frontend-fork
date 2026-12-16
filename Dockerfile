FROM node:24.23.0-alpine3.25@sha256:c20202e30389495313c0525dea9595a486ff2b09dda6bdf40bf95706e2498a54

ENV NODE_ENV=production \
    FRONTEND_HOST=0.0.0.0 \
    FRONTEND_PORT=5173 \
    BACKEND_URL=https://api.cdnfolder.ru

WORKDIR /app

COPY server.js index.html styles.css synapse-appearance.css app.js sw.js favicon.svg ./
COPY js ./js

USER node:node
EXPOSE 5173

CMD ["node", "server.js"]
