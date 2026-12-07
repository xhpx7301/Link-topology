#!/usr/bin/env bash
set -euo pipefail

# One-click server installer for Link-Topology
REPO_URL="${REPO_URL:-https://github.com/xhpx7301/Link-topology.git}"
APP_DIR="/opt/link-monitor"
CFG_DIR="/etc/link-monitor"
DATA_DIR="/var/lib/link-monitor"
LISTEN_HOST="${LISTEN_HOST:-127.0.0.1}"
LISTEN_PORT="${LISTEN_PORT:-18860}"
DOMAIN="${DOMAIN:-}"

echo "[link-monitor] Installing server to ${APP_DIR}..."
mkdir -p "$APP_DIR" "$CFG_DIR" "$DATA_DIR"

if [ -d "${APP_DIR}/.git" ]; then
  git -C "$APP_DIR" pull --ff-only
else
  rm -rf "$APP_DIR"
  git clone --depth 1 "$REPO_URL" "$APP_DIR"
fi

chmod 755 "${APP_DIR}/server.py" "${APP_DIR}/scripts/link-monitor-passwd"
ln -sf "${APP_DIR}/scripts/link-monitor-passwd" /usr/local/bin/link-monitor-passwd

if [ ! -f "${CFG_DIR}/config.json" ]; then
  python3 - "$CFG_DIR" "$LISTEN_HOST" "$LISTEN_PORT" "$DOMAIN" <<'PY'
import hashlib, json, os, secrets, sys
from pathlib import Path

cfg_dir = Path(sys.argv[1])
listen_host, listen_port, domain = sys.argv[2], int(sys.argv[3]), sys.argv[4]
init_pw = secrets.token_urlsafe(12)
salt = secrets.token_hex(16)
pw_hash = hashlib.pbkdf2_hmac("sha256", init_pw.encode(), salt.encode(), 120000).hex()

cfg = {
    "domain": domain,
    "listen_host": listen_host,
    "listen_port": listen_port,
    "retention_days": 7,
    "probe_interval_seconds": 30,
    "push_token": secrets.token_hex(24),
    "session_secret": secrets.token_hex(32),
    "web_username": "admin",
    "web_password_salt": salt,
    "web_password_hash": pw_hash,
    "ui": {
        "theme": "dark",
        "bg_image": "",
        "bg_opacity": 0.35,
        "bg_blur": 2,
        "flow_anim": True,
        "flow_speed": 0.6,
    },
    "alert": {
        "enabled": False,
        "wecom": False,
        "telegram": False,
        "fail_streak": 4,
        "recover_streak": 3,
        "cooldown_seconds": 1800,
        "root_cause_min_links": 2,
        "node_offline_seconds": 300,
        "latency_mode": "median_5m",
        "latency_min_samples": 3,
        "latency_ratio_pct": 60,
        "consec_fail_error": 2,
        "fail_min_samples": 4,
        "warn_fail_pct": 12,
        "err_fail_pct": 30,
        "icmp_min_sent": 12,
        "warn_icmp_pct": 15,
        "err_icmp_pct": 30,
        "telegram_bot_token": "",
        "telegram_chat_ids": [],
        "telegram_api_base": "https://api.telegram.org",
        "wecom_corp_id": "",
        "wecom_agent_id": 0,
        "wecom_secret": "",
        "wecom_proxy_base": "https://qyapi.weixin.qq.com",
        "wecom_to_user": "@all",
    },
}
cfg_path = cfg_dir / "config.json"
cfg_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
os.chmod(cfg_path, 0o600)

pw_path = cfg_dir / "initial-password.txt"
pw_path.write_text(init_pw + "\n", encoding="utf-8")
os.chmod(pw_path, 0o600)
print(f"[link-monitor] Generated initial config at {cfg_path}")
print(f"[link-monitor] Initial web password saved to {pw_path} (run `link-monitor-passwd` to change)")
PY
fi

cat > /etc/systemd/system/link-monitor.service <<EOF
[Unit]
Description=Link-Topology Multi-Chain Network Monitor
After=network-online.target

[Service]
Type=simple
WorkingDirectory=${APP_DIR}
ExecStart=/usr/bin/python3 ${APP_DIR}/server.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now link-monitor.service
systemctl is-active link-monitor.service
echo "[link-monitor] Server running on http://${LISTEN_HOST}:${LISTEN_PORT}"
