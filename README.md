# NetWatch — Raspberry Pi Network Dashboard

A network monitoring dashboard for Raspberry Pi, designed to supervise a **WireGuard (piVPN) + Pi-hole + network security** setup from a local web interface.

## Features

- **WireGuard**: service status, currently connected peers (name, IP, traffic), last activity per peer
- **Pi-hole v5/v6**: DNS statistics, block rate, top blocked domains (automatic authentication via `cli_pw`)
- **Network security**: calculated security score, Fail2ban (active jails + banned IPs), failed SSH attempts, listening ports
- **System**: CPU temperature, RAM, disk, uptime, public IP
- Auto-refresh every 30 seconds

## Stack

- **Backend**: Python 3 + Flask (system Debian/Raspbian package)
- **Frontend**: Vanilla HTML/CSS/JS (no external dependencies)
- **Data sources**: journald, `wg show` command, Pi-hole API, system tools

## Prerequisites

- Raspberry Pi running Raspberry Pi OS (Bullseye or Bookworm)
- piVPN with WireGuard configured
- Pi-hole v5 or v6 installed
- Python 3 + Flask: `sudo apt install python3-flask`

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/your-user/netwatch.git
cd netwatch
```

### 2. Run the installer

```bash
sudo bash install.sh
```

The script automatically detects the current user and:
- Copies files to `/opt/network-dashboard/`
- Configures the required sudo permissions
- Installs and starts the systemd service

### 3. Access the dashboard

```
http://<YOUR_PI_IP>:5000
```

> **Do not expose port 5000 to the internet.** Access the dashboard only from your local network or via VPN.

## Configuration

### WireGuard peer names

Peer names are read from `/etc/wireguard/wg0.conf`. The installer grants read access automatically. If names still show as truncated public keys, grant read permission manually:

```bash
sudo chmod 640 /etc/wireguard/wg0.conf
sudo chgrp YOUR_USER /etc/wireguard/wg0.conf
```

Supported config formats:
- **piVPN format**: `### begin client_name ###` / `### end client_name ###` blocks
- **Comment format**: `# client_name` line before `PublicKey =`

### Pi-hole v6 authentication

Authentication is handled automatically via `/etc/pihole/cli_pw`. If Pi-hole data does not appear, ensure the service user can read this file:

```bash
sudo chmod 640 /etc/pihole/cli_pw
sudo chgrp YOUR_USER /etc/pihole/cli_pw
```

### Firewall

Port 5000 must be open for your local network (and optionally for the VPN subnet):

```bash
sudo iptables -I INPUT -s 192.168.1.0/24 -p tcp --dport 5000 -j ACCEPT
sudo iptables -I INPUT -s 10.6.0.0/24 -p tcp --dport 5000 -j ACCEPT
sudo netfilter-persistent save
```

## Useful commands

```bash
# Service status
sudo systemctl status network-dashboard

# Live logs
sudo journalctl -u network-dashboard -f

# Restart
sudo systemctl restart network-dashboard

# Test the API
curl -s http://localhost:5000/api/status | python3 -m json.tool
```

## Project structure

```
netwatch/
├── app.py                      # Flask backend
├── index.html                  # Dashboard template (HTML/CSS/JS)
├── network-dashboard.service   # Systemd service unit
├── sudoers-dashboard           # Sudo permissions
├── install.sh                  # Installation script
└── README.md
```
