#!/usr/bin/env bash
set -euo pipefail

# Deploy PeerGate Control Plane + Built-in WSS Relay to a Linux host via Docker Compose.
# Binds 127.0.0.1:31080 ONLY — does NOT touch existing reverse proxies or sites.
# Usage: ./deploy/deploy-server.sh <ssh-host> [public-https-url]
HOST="${1:?Usage: ./deploy/deploy-server.sh <ssh-host> [public-https-url]}"
PUBLIC_URL="${2:-https://pg.example.com}"
REMOTE_DIR="/opt/peergate"

echo "==> Syncing PeerGate to ${HOST}:${REMOTE_DIR} ..."
ssh "$HOST" "mkdir -p ${REMOTE_DIR}/data"
rsync -az --delete \
  --exclude '.git' \
  --exclude 'dist' \
  --exclude 'data' \
  --exclude '.env' \
  --exclude 'android' \
  --exclude 'desktop' \
  --exclude 'web/console/ui/node_modules' \
  ./ "${HOST}:${REMOTE_DIR}/"

echo "==> Building and starting peergate-server on ${HOST} (127.0.0.1:31080, public: ${PUBLIC_URL}) ..."
ssh "$HOST" "cd ${REMOTE_DIR} && printf 'PEERGATE_PUBLIC_URL=%s\n' '${PUBLIC_URL}' > .env && docker compose up -d --build"

echo "==> Done. Configure reverse proxy (WebSocket enabled): ${PUBLIC_URL} -> http://127.0.0.1:31080"
echo "==> First-boot admin password file (if newly initialized): ssh ${HOST} 'cat ${REMOTE_DIR}/data/admin.password'"
