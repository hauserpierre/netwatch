#!/bin/bash
# ═══════════════════════════════════════════════════
#  NetWatch — Automated installation script
#  WireGuard + Pi-hole + Network Security Dashboard
# ═══════════════════════════════════════════════════

set -e
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'
log()  { echo -e "${BLUE}[NetWatch]${NC} $1"; }
ok()   { echo -e "${GREEN}[  OK  ]${NC} $1"; }
warn() { echo -e "${YELLOW}[ WARN ]${NC} $1"; }
err()  { echo -e "${RED}[ ERR  ]${NC} $1"; exit 1; }

echo ""
echo -e "${BLUE}╔══════════════════════════════════════╗${NC}"
echo -e "${BLUE}║    NetWatch — Installation            ║${NC}"
echo -e "${BLUE}╚══════════════════════════════════════╝${NC}"
echo ""

# Check root
[ "$EUID" -ne 0 ] && err "Run this script with sudo: sudo bash install.sh"

INSTALL_DIR="/opt/network-dashboard"
# Detect the current user (the one who ran sudo)
SERVICE_USER="${SUDO_USER:-pi}"

log "Detected user: $SERVICE_USER"

# ── 1. System dependencies ──
log "Updating package list and installing dependencies..."
apt-get update -qq
apt-get install -y python3 python3-flask -qq
ok "Python3 + Flask installed"

# ── 2. Copy files ──
log "Copying files to $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR/templates"
cp app.py "$INSTALL_DIR/"
cp index.html "$INSTALL_DIR/templates/"
chown -R "$SERVICE_USER:$SERVICE_USER" "$INSTALL_DIR"
ok "Files copied"

# ── 3. Sudoers ──
log "Configuring sudo permissions..."
# Replace the placeholder with the actual user
sed "s/pi/$SERVICE_USER/g" sudoers-dashboard > /etc/sudoers.d/network-dashboard
chmod 440 /etc/sudoers.d/network-dashboard
visudo -cf /etc/sudoers.d/network-dashboard && ok "Sudo permissions configured" || err "Error in sudoers file"

# ── 4. Pi-hole cli_pw permissions ──
if [ -f /etc/pihole/cli_pw ]; then
    log "Configuring Pi-hole access..."
    chmod 640 /etc/pihole/cli_pw
    chgrp "$SERVICE_USER" /etc/pihole/cli_pw
    ok "Pi-hole access configured"
fi

# ── 5. Systemd service ──
log "Installing systemd service..."
sed "s/User=pi/User=$SERVICE_USER/g" network-dashboard.service > /etc/systemd/system/network-dashboard.service
systemctl daemon-reload
systemctl enable network-dashboard
systemctl start network-dashboard
ok "Service started"

# ── 6. Verification ──
sleep 2
if systemctl is-active --quiet network-dashboard; then
    ok "NetWatch is running!"
    echo ""
    PI_IP=$(hostname -I | awk '{print $1}')
    echo -e "${GREEN}╔══════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║  Dashboard available at:                      ║${NC}"
    echo -e "${GREEN}║  http://${PI_IP}:5000                         ║${NC}"
    echo -e "${GREEN}╚══════════════════════════════════════════════╝${NC}"
else
    warn "Service does not seem to be starting. Check with:"
    echo "  sudo journalctl -u network-dashboard -n 30"
fi
echo ""
