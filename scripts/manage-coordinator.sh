#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${MEOWNET_DATA:-/var/lib/meownet}"
API_URL="${MEOWNET_API:-https://127.0.0.1:8443}"
TOKEN_FILE="${DATA_DIR}/admin.token"

token() {
  if [[ -n "${MEOWNET_ADMIN_TOKEN:-}" ]]; then
    echo "$MEOWNET_ADMIN_TOKEN"
  elif [[ -f "$TOKEN_FILE" ]]; then
    cat "$TOKEN_FILE"
  else
    echo "Admin token not found at $TOKEN_FILE" >&2
    exit 1
  fi
}

api() {
  local method="$1"
  local path="$2"
  curl -fsSk -X "$method" -H "Authorization: Bearer $(token)" -H "Content-Type: application/json" "${API_URL}${path}"
}

cmd="${1:-help}"
shift || true

case "$cmd" in
  status)
    systemctl status meownet-coordinator --no-pager || true
    echo "---"
    curl -fsSk "${API_URL}/api/stats"
    echo ""
    ;;
  nodes)
    api GET /api/admin/nodes
    echo ""
    ;;
  ban)
    [[ $# -ge 1 ]] || { echo "Usage: meownet-ctl ban <node_id>"; exit 1; }
    api POST "/api/admin/nodes/$1/ban"
    echo ""
    ;;
  unban)
    [[ $# -ge 1 ]] || { echo "Usage: meownet-ctl unban <node_id>"; exit 1; }
    api POST "/api/admin/nodes/$1/unban"
    echo ""
    ;;
  check)
    [[ $# -ge 1 ]] || { echo "Usage: meownet-ctl check <node_id>"; exit 1; }
    api POST "/api/admin/nodes/$1/challenge"
    echo ""
    ;;
  certs)
    api GET /api/admin/certs
    echo ""
    ;;
  renew-cert)
    api POST /api/admin/certs/renew-server
    echo ""
    ;;
  revoke-cert)
    [[ $# -ge 1 ]] || { echo "Usage: meownet-ctl revoke-cert <serial>"; exit 1; }
    api POST "/api/admin/certs/$1/revoke"
    echo ""
    ;;
  audit)
    api GET /api/admin/audit
    echo ""
    ;;
  token)
    token
    ;;
  logs)
    journalctl -u meownet-coordinator -n 100 --no-pager
    ;;
  *)
    cat <<EOF
MeowNet Coordinator Management CLI
Usage: meownet-ctl <command> [args]

Commands:
  status                 Show systemd status & live network capacity
  nodes                  List connected nodes, hardware & anti-fraud scores
  check <node_id>        Queue immediate anti-fraud re-verification challenge
  ban <node_id>          Ban a node and revoke its trust certificate
  unban <node_id>        Unban a node for re-verification
  certs                  List CA, server, and node trust certificates
  renew-cert             Force-renew and hot-reload coordinator TLS certificate
  revoke-cert <serial>   Revoke a certificate by serial number
  audit                  Show security & anti-fraud audit log
  token                  Print admin bearer token
  logs                   Show recent coordinator journal logs
EOF
    ;;
esac
