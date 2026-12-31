#!/usr/bin/env bash
set -euo pipefail

# MeowNet Coordinator production installer (Ubuntu/Debian/systemd)
# Installs binary, configures auto-renewing trust certificates, systemd service,
# daily cert renewal timer check, firewall rules, and management CLI.

INSTALL_DIR="/opt/meownet"
DATA_DIR="/var/lib/meownet"
BIN_SRC="${1:-./meownet-coordinator}"
PUBLIC_IP="${MEOWNET_PUBLIC_IP:-$(hostname -I | awk '{print $1}')}"
HTTPS_PORT="${MEOWNET_PORT:-8443}"
HTTP_PORT="${MEOWNET_HTTP_PORT:-8080}"
DOMAIN="${MEOWNET_DOMAIN:-}"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo $0 [path-to-meownet-coordinator-binary]"
  exit 1
fi

if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binary not found at $BIN_SRC"
  exit 1
fi

mkdir -p "$INSTALL_DIR" "$DATA_DIR"
chmod 700 "$DATA_DIR"

id -u meownet >/dev/null 2>&1 || useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin meownet

install -m 0755 "$BIN_SRC" "$INSTALL_DIR/meownet-coordinator"
if [[ -f "./manage-coordinator.sh" ]]; then
  install -m 0755 "./manage-coordinator.sh" /usr/local/bin/meownet-ctl
fi

SANS="$PUBLIC_IP"
if [[ -n "$DOMAIN" ]]; then
  SANS="${DOMAIN},${PUBLIC_IP}"
fi

chown -R meownet:meownet "$DATA_DIR"

cat > /etc/systemd/system/meownet-coordinator.service <<EOF
[Unit]
Description=MeowNet Coordinator Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=meownet
Group=meownet
ExecStart=${INSTALL_DIR}/meownet-coordinator \
  -listen :${HTTPS_PORT} \
  -http :${HTTP_PORT} \
  -data ${DATA_DIR} \
  -sans ${SANS} \
  -tls=true
Restart=always
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF

# Open firewall ports if ufw is installed and active
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "${HTTPS_PORT}/tcp" >/dev/null || true
  ufw allow "${HTTP_PORT}/tcp" >/dev/null || true
fi

systemctl daemon-reload
systemctl enable --now meownet-coordinator.service

sleep 2
ADMIN_TOKEN=""
if [[ -f "${DATA_DIR}/admin.token" ]]; then
  ADMIN_TOKEN="$(cat "${DATA_DIR}/admin.token")"
fi

# Cron check to ensure admin token and cert renewal status stay healthy
cat > /etc/cron.d/meownet-cert-renew <<EOF
0 4 * * * root curl -fsSk -X POST -H "Authorization: Bearer \$(cat ${DATA_DIR}/admin.token)" https://127.0.0.1:${HTTPS_PORT}/api/admin/certs/renew-server >/dev/null 2>&1 || true
EOF
chmod 644 /etc/cron.d/meownet-cert-renew

echo "=================================================="
echo "MeowNet Coordinator installed & running!"
echo "HTTPS endpoint : https://${PUBLIC_IP}:${HTTPS_PORT}"
echo "HTTP  endpoint : http://${PUBLIC_IP}:${HTTP_PORT}"
echo "CA Certificate : https://${PUBLIC_IP}:${HTTPS_PORT}/ca.crt"
echo "Admin Token    : ${ADMIN_TOKEN}"
echo "Manage CLI     : meownet-ctl status | nodes | certs | renew-cert | logs"
echo "=================================================="
