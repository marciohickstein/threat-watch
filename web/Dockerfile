# Build context is web/. One image serves API + dashboard + socket.io on $PORT (HTTP, behind nginx).
# Stage 1: build the dashboard.
FROM node:24-slim AS frontend
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build          # -> /frontend/dist

# Stage 2: backend runtime (keeps devDeps: tsx runs at runtime and for the .ts migration glob).
FROM node:24-slim AS runtime
WORKDIR /app/backend
COPY backend/package.json backend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY backend/ ./
COPY --from=frontend /frontend/dist /app/frontend/dist

ENV TLS=off \
    HOST=0.0.0.0 \
    PORT=3200 \
    STATIC_DIR=/app/frontend/dist
EXPOSE 3200

# Drop root: the node image ships a non-root `node` user. The app only reads /app and talks to Postgres.
USER node

# /health only answers after migrations run on boot. No curl in the slim image, so use node.
HEALTHCHECK --interval=10s --timeout=3s --start-period=30s --retries=5 \
  CMD node -e "fetch('http://127.0.0.1:'+process.env.PORT+'/health').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"

# Exec form so the process is PID 1 and receives SIGTERM (fast, clean redeploys).
CMD ["node", "--import", "tsx", "src/server.ts"]
