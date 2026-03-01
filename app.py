from flask import Flask, render_template, jsonify
import subprocess
import json
import re
import os
import time
from datetime import datetime, timedelta
import urllib.request

app = Flask(__name__)

# ── Helpers ──────────────────────────────────────────────────────────────────

def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return r.stdout
    except Exception:
        return ""

def get_public_ip():
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=5) as r:
            return r.read().decode()
    except:
        return "Unavailable"

# ── WireGuard ─────────────────────────────────────────────────────────────────

def get_wireguard_peer_names():
    """Build a pubkey → name mapping from /etc/wireguard/wg0.conf.
    Supports the piVPN format (### begin NAME ###) and the comment format (# name).
    """
    mapping = {}
    content = ""
    try:
        with open("/etc/wireguard/wg0.conf") as f:
            content = f.read()
    except PermissionError:
        content = run(["sudo", "cat", "/etc/wireguard/wg0.conf"])
    except Exception:
        return mapping

    if not content:
        return mapping

    # piVPN format: ### begin NAME ###\n[Peer]\nPublicKey = PUBKEY\n### end NAME ###
    blocks = re.split(r"### begin (.+?) ###", content)
    if len(blocks) > 1:
        for i in range(1, len(blocks), 2):
            name = blocks[i].strip()
            block_content = blocks[i + 1] if i + 1 < len(blocks) else ""
            m = re.search(r"PublicKey\s*=\s*(\S+)", block_content)
            if m:
                mapping[m.group(1)] = name
        if mapping:
            return mapping

    # Alternative format: # name comment before [Peer] / PublicKey
    current_name = None
    for line in content.split("\n"):
        line = line.strip()
        if line.startswith("[Peer]"):
            current_name = None
        elif line.startswith("# ") and not line.startswith("# Permissions"):
            current_name = line[2:].strip()
        elif line.startswith("PublicKey") and "=" in line and current_name:
            pubkey = line.split("=", 1)[1].strip()
            mapping[pubkey] = current_name
            current_name = None

    return mapping


def get_wireguard_peers():
    """Read active WireGuard peers via wg show wg0 dump."""
    try:
        peer_names = get_wireguard_peer_names()
        raw = run(["sudo", "wg", "show", "wg0", "dump"])
        clients = []
        lines = raw.strip().split("\n")[1:]  # skip interface line
        for line in lines:
            parts = line.split("\t")
            if len(parts) < 7:
                continue
            pubkey = parts[0]
            last_hs = int(parts[4]) if parts[4].isdigit() else 0
            connected = last_hs > 0 and (time.time() - last_hs) < 180
            if not connected:
                continue
            endpoint = parts[2] if parts[2] != "(none)" else "—"
            ip = endpoint.rsplit(":", 1)[0] if ":" in endpoint else endpoint
            clients.append({
                "name": peer_names.get(pubkey, pubkey[:16] + "…"),
                "real_ip": ip,
                "bytes_rx": int(parts[5]) if parts[5].isdigit() else 0,
                "bytes_tx": int(parts[6]) if parts[6].isdigit() else 0,
                "connected_since": "Active",
            })
        return clients
    except Exception:
        return []

def get_wireguard_history(limit=80):
    """Connection history based on polling 'wg show wg0 dump'.
    Each peer appears with its last handshake timestamp (= last known connection).
    WireGuard kernel logs are debug-level (disabled by default on Raspberry Pi OS),
    making this polling approach more reliable.
    """
    peer_names = get_wireguard_peer_names()
    raw = run(["sudo", "wg", "show", "wg0", "dump"])
    events = []
    now = time.time()

    for line in raw.strip().split("\n")[1:]:  # skip interface line
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        pubkey = parts[0]
        last_hs = int(parts[4]) if parts[4].isdigit() else 0
        if last_hs == 0:
            continue  # peer never seen
        endpoint = parts[2] if parts[2] != "(none)" else ""
        ip = endpoint.rsplit(":", 1)[0] if ":" in endpoint else "—"
        name = peer_names.get(pubkey, pubkey[:16] + "…")
        connected = (now - last_hs) < 180

        events.append({
            "ts": datetime.fromtimestamp(last_hs).strftime("%Y-%m-%d %H:%M:%S"),
            "type": "connect" if connected else "info",
            "name": name,
            "ip": ip,
        })

    # Sort by most recent first
    events.sort(key=lambda e: e["ts"], reverse=True)
    return events[:limit]

def get_wireguard_service_status():
    for svc in ["wg-quick@wg0", "wg-quick@wg1"]:
        out = run(["systemctl", "is-active", svc]).strip()
        if out in ("active", "inactive", "failed"):
            return {"service": svc, "status": out}
    return {"service": "wireguard", "status": "unknown"}

def get_wireguard_rejected():
    """WireGuard rejected connection attempts (invalid handshakes) are logged
    at kernel debug level, disabled by default on Raspberry Pi OS.
    To enable: echo 'module wireguard +p' | sudo tee /sys/kernel/debug/dynamic_debug/control
    """
    return []

# ── Pi-hole ───────────────────────────────────────────────────────────────────

_pihole_sid = None

def _get_pihole_sid():
    """Obtain a Pi-hole v6 session ID using the CLI password."""
    global _pihole_sid
    try:
        pw = ""
        if os.path.exists("/etc/pihole/cli_pw"):
            with open("/etc/pihole/cli_pw") as f:
                pw = f.read().strip()
        if not pw:
            return None
        payload = json.dumps({"password": pw}).encode()
        req = urllib.request.Request(
            "http://localhost/api/auth",
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "NetWatch/1.0"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read().decode())
            sid = data.get("session", {}).get("sid")
            if sid:
                _pihole_sid = sid
                return sid
    except Exception:
        pass
    return None

def _pihole_get(path):
    """Authenticated request to the Pi-hole v6 API."""
    global _pihole_sid
    for attempt in range(2):
        if not _pihole_sid:
            _pihole_sid = _get_pihole_sid()
        if not _pihole_sid:
            return None
        try:
            req = urllib.request.Request(
                f"http://localhost{path}",
                headers={"sid": _pihole_sid, "User-Agent": "NetWatch/1.0"}
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            if e.code == 401:
                _pihole_sid = None  # Session expired, retry
                continue
        except Exception:
            return None
    return None

def get_pihole_stats():
    # Pi-hole v6
    data = _pihole_get("/api/stats/summary")
    if data and "queries" in data:
        q = data.get("queries", {})
        return {
            "dns_queries_today": q.get("total", 0),
            "ads_blocked_today": q.get("blocked", 0),
            "ads_percentage_today": q.get("percent_blocked", 0),
            "domains_being_blocked": data.get("gravity", {}).get("domains_being_blocked", 0),
            "unique_clients": data.get("clients", {}).get("active", 0),
        }
    # Pi-hole v5 fallback
    try:
        req = urllib.request.Request("http://localhost/admin/api.php?summary", headers={"User-Agent": "NetWatch/1.0"})
        with urllib.request.urlopen(req, timeout=5) as r:
            d = json.loads(r.read().decode())
            if "dns_queries_today" in d:
                return d
    except Exception:
        pass
    return {}

def _parse_top_domains(data):
    """Parse a Pi-hole response, trying multiple known keys for top domains."""
    for key in ("top_domains", "blocked_domains", "domains", "blocked"):
        top = data.get(key)
        if not top:
            continue
        try:
            if isinstance(top, list):
                result = {item["domain"]: item["count"] for item in top if "domain" in item}
                if result:
                    return result
            elif isinstance(top, dict):
                return top
        except (KeyError, TypeError):
            continue
    return None

def get_pihole_top_blocked(n=5):
    # Pi-hole v6 — primary endpoint
    data = _pihole_get(f"/api/stats/top_domains?blocked=true&count={n}")
    if data:
        result = _parse_top_domains(data)
        if result:
            return result

    # Pi-hole v6 — alternative endpoint
    data2 = _pihole_get(f"/api/stats/top_blocked?count={n}")
    if data2:
        result = _parse_top_domains(data2)
        if result:
            return result

    # Pi-hole v5 fallback
    try:
        req = urllib.request.Request(f"http://localhost/admin/api.php?topItems={n}", headers={"User-Agent": "NetWatch/1.0"})
        with urllib.request.urlopen(req, timeout=5) as r:
            d = json.loads(r.read().decode())
            return d.get("top_ads", {})
    except Exception:
        return {}


# ── Network Security ──────────────────────────────────────────────────────────

def get_open_ports():
    raw = run(["sudo", "ss", "-tlnp"])
    ports = []
    for line in raw.split("\n")[1:]:
        parts = line.split()
        if len(parts) >= 4:
            addr = parts[3]
            proc = parts[6] if len(parts) > 6 else ""
            ports.append({"addr": addr, "process": proc})
    return ports

def get_failed_ssh(limit=10):
    raw = run(["sudo", "journalctl", "-u", "ssh", "-u", "sshd",
               "-n", "200", "--no-pager", "-o", "short-iso"])
    fails = []
    for line in raw.split("\n"):
        if "Failed password" in line or "Invalid user" in line:
            m = re.search(r"from (\S+) port", line)
            ip = m.group(1) if m else "?"
            parts = line.split()
            ts = parts[0] if parts else ""
            fails.append({"ts": ts, "ip": ip, "raw": line.strip()})
    return fails[-limit:]

def get_fail2ban_status():
    raw = run(["sudo", "fail2ban-client", "status"])
    if not raw:
        return {"installed": False, "jails": []}
    jails = re.findall(r"Jail list:\s+(.+)", raw)
    jail_list = [j.strip() for j in jails[0].split(",")] if jails else []
    details = []
    for jail in jail_list:
        j_raw = run(["sudo", "fail2ban-client", "status", jail])
        banned = re.search(r"Banned IP list:\s+(.*)", j_raw)
        currently = re.search(r"Currently banned:\s+(\d+)", j_raw)
        details.append({
            "name": jail,
            "currently_banned": int(currently.group(1)) if currently else 0,
            "banned_ips": banned.group(1).split() if banned else [],
        })
    return {"installed": True, "jails": details}

def get_system_info():
    uptime = run(["uptime", "-p"]).strip()
    cpu_temp = ""
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            cpu_temp = f"{int(f.read().strip()) / 1000:.1f}°C"
    except:
        pass
    mem = run(["free", "-m"]).split("\n")
    mem_info = {}
    for line in mem:
        if line.startswith("Mem:"):
            parts = line.split()
            mem_info = {"total": parts[1], "used": parts[2], "free": parts[3]}
    disk = run(["df", "-h", "/"]).split("\n")
    disk_info = {}
    for line in disk[1:]:
        parts = line.split()
        if parts:
            disk_info = {"total": parts[1], "used": parts[2], "avail": parts[3], "pct": parts[4]}
    return {"uptime": uptime, "cpu_temp": cpu_temp, "mem": mem_info, "disk": disk_info}

def get_last_updates():
    raw = run(["tail", "-20", "/var/log/dpkg.log"])
    lines = [l for l in raw.split("\n") if "upgrade" in l or "install" in l]
    return lines[-5:]

# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/status")
def api_status():
    return jsonify({
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "public_ip": get_public_ip(),
        "wireguard": {
            "service": get_wireguard_service_status(),
            "clients": get_wireguard_peers(),
            "history": get_wireguard_history(),
            "rejected": get_wireguard_rejected(),
        },
        "pihole": {
            "stats": get_pihole_stats(),
            "top_blocked": get_pihole_top_blocked(),
        },
        "security": {
            "open_ports": get_open_ports(),
            "failed_ssh": get_failed_ssh(),
            "fail2ban": get_fail2ban_status(),
        },
        "system": get_system_info(),
        "updates": get_last_updates(),
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
