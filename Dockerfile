FROM node:24-alpine

WORKDIR /app

COPY package.json server.js db.js ./
COPY public ./public

RUN mkdir -p /data && chown -R node:node /app /data

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3456 \
    TRUST_PROXY=1 \
    AUDIT_STDOUT=1 \
    DATA_DIR=/data

USER node

EXPOSE 3456

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3456/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
