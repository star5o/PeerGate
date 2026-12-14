#!/bin/sh
set -eu

STATE_PATH="${PEERGATE_STATE:-/root/.peergate/state.json}"
mkdir -p "$(dirname "$STATE_PATH")"

if [ ! -f "$STATE_PATH" ] && [ -n "${PEERGATE_SERVER_URL:-}" ] && [ -n "${PEERGATE_INVITE_CODE:-}" ]; then
  echo "==> First boot: enrolling PeerGate node with ${PEERGATE_SERVER_URL} ..."
  set -- join --state "$STATE_PATH" --server "$PEERGATE_SERVER_URL" --code "$PEERGATE_INVITE_CODE"
  if [ -n "${PEERGATE_NODE_NAME:-}" ]; then
    set -- "$@" --name "$PEERGATE_NODE_NAME"
  fi
  if [ -n "${PEERGATE_PREFERRED_IP:-}" ]; then
    set -- "$@" --ip "$PEERGATE_PREFERRED_IP"
  fi
  peergate "$@"
fi

exec peergate daemon --state "$STATE_PATH" \
  --listen "${PEERGATE_LOCAL_LISTEN:-127.0.0.1:31090}" \
  --iface "${PEERGATE_IFACE:-pg0}" \
  --port "${PEERGATE_DIRECT_PORT:-31820}"
