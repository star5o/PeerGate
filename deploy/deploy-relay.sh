#!/usr/bin/env bash
set -euo pipefail

# Deploy stateless L4 WireGuard Relay (UDP 31820 + TLS-WSS 31443 with cert pinning).
# Usage: PEERGATE_RELAY_SECRET=<secret> ./deploy/deploy-relay.sh <ssh-host> <relay-public-ip>
HOST="${1:?Usage: PEERGATE_RELAY_SECRET=<secret> ./deploy/deploy-relay.sh <ssh-host> <relay-public-ip>}"
PUBLIC_IP="${2:?Usage: PEERGATE_RELAY_SECRET=<secret> ./deploy/deploy-relay.sh <ssh-host> <relay-public-ip>}"
SECRET="${PEERGATE_RELAY_SECRET:?set PEERGATE_RELAY_SECRET from Control Plane -> Relays}"

echo "==> Cross-compiling peergate-relay (linux/amd64)..."
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/peergate-relay-linux-amd64 ./cmd/peergate-relay

echo "==> Uploading binary and systemd unit to ${HOST}..."
ssh "$HOST" "mkdir -p /opt/peergate-relay/data"
scp dist/peergate-relay-linux-amd64 "${HOST}:/usr/local/bin/peergate-relay"
scp deploy/peergate-relay.service "${HOST}:/etc/systemd/system/peergate-relay.service"

ssh "$HOST" "cat > /opt/peergate-relay/relay.env <<EOF
PEERGATE_RELAY_UDP=:31820
PEERGATE_RELAY_WSS=:31443
PEERGATE_RELAY_DATA=/opt/peergate-relay/data
PEERGATE_RELAY_HOSTS=${PUBLIC_IP}
PEERGATE_RELAY_SECRET=${SECRET}
EOF
chmod 600 /opt/peergate-relay/relay.env
chmod +x /usr/local/bin/peergate-relay
systemctl daemon-reload
systemctl enable --now peergate-relay
sleep 1
journalctl -u peergate-relay -n 15 --no-pager"

echo "==> Remember to open 31820/udp and 31443/tcp in your firewall/security group, then paste the SHA-256 fingerprint above into Control Plane -> Relays."
