#!/usr/bin/env python3
"""
Link-Topology Cloud-Synced Oneshot Probe Agent (Python 3 stdlib, 0 MB idle RAM).
- Pulls targets for `node_id` from GET /api/probe/config?node=<node_id>
- Falls back to cached targets (/var/cache/link-probe-targets.json) or static `targets`
- Supports TCP handshake RTT (mode="tcp"), 1-Byte TCP Echo RTT (mode="echo"), and ICMP ping
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

CONFIG_PATH = Path(sys.argv[1] if len(sys.argv) > 1 else "/etc/link-probe.json")
CACHE_PATH = Path("/var/cache/link-probe-targets.json")


def fetch_cloud_targets(cfg: dict) -> tuple[str, list[dict]]:
    push_url = str(cfg.get("push_url", "")).strip()
    server_url = str(cfg.get("server_url", "")).strip().rstrip("/")
    node_id = str(cfg.get("node_id", "")).strip()
    token = str(cfg.get("push_token", "")).strip()

    if not server_url and push_url.endswith("/api/push"):
        server_url = push_url[:-9]

    if node_id and server_url and token:
        url = f"{server_url}/api/probe/config?node={urllib.parse.quote(node_id)}"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": "Bearer " + token,
                "User-Agent": "link-probe-py/2.1",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            targets = data.get("targets")
            if isinstance(targets, list):
                resolved_push = str(data.get("push_url") or push_url or f"{server_url}/api/push")
                interval_file = os.environ.get("LINK_PROBE_INTERVAL_FILE")
                interval = data.get("interval_seconds")
                if interval_file and type(interval) is int:
                    try:
                        Path(interval_file).write_text(f"{interval}\n", encoding="ascii")
                    except OSError:
                        pass
                try:
                    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
                    CACHE_PATH.write_text(
                        json.dumps({"push_url": resolved_push, "targets": targets}, ensure_ascii=False),
                        encoding="utf-8",
                    )
                except Exception:
                    pass
                return resolved_push, targets
        except Exception:
            if CACHE_PATH.exists():
                try:
                    cached = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
                    if isinstance(cached.get("targets"), list):
                        return str(cached.get("push_url") or push_url), cached["targets"]
                except Exception:
                    pass

    return push_url or f"{server_url}/api/push", list(cfg.get("targets") or [])


def probe_tcp_or_echo(host: str, port: int, mode: str, ipv6: bool, timeout: float = 3.0) -> tuple[bool, float | None]:
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    try:
        infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False, None

    deadline = time.perf_counter() + timeout
    for af, socktype, proto, _, sockaddr in infos:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            break
        try:
            with socket.socket(af, socktype, proto) as sock:
                sock.settimeout(remaining)
                start = time.perf_counter()
                sock.connect(sockaddr)
                if mode == "echo":
                    start = time.perf_counter()
                    remaining = deadline - start
                    if remaining <= 0:
                        break
                    sock.settimeout(remaining)
                    sock.sendall(b"P")
                    if sock.recv(16) != b"P":
                        continue
                return True, round((time.perf_counter() - start) * 1000.0, 2)
        except OSError:
            continue
    return False, None


def probe_icmp(host: str, ipv6: bool, count: int = 3) -> tuple[int, int, float | None]:
    if not host or host.startswith("-"):
        return 0, 0, None
    if ipv6 and ":" not in host:
        try:
            addresses = socket.getaddrinfo(host, None, socket.AF_INET6, socket.SOCK_DGRAM)
        except (OSError, UnicodeError):
            return 0, 0, None
        if not addresses:
            return 0, 0, None
        host = addresses[0][4][0]
    primary = ["ping", "-6" if ipv6 else "-4"]
    fallback = ["ping6" if ipv6 else "ping"]
    env = {**os.environ, "LC_ALL": "C"}
    for cmd in (primary + ["-i", "0.2"], primary, fallback):
        try:
            res = subprocess.run(cmd + ["-c", str(count), "-W", "2", host], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True, timeout=8, env=env)
            m = re.search(r"(\d+)\s+packets?\s+transmitted,\s+(\d+)\s+(?:packets?\s+)?received", res.stdout)
            if m:
                sent = int(m.group(1))
                recvd = int(m.group(2))
                avg_rtt = None
                mr = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", res.stdout)
                if mr and recvd > 0:
                    avg_rtt = round(float(mr.group(1)), 2)
                return sent, max(0, sent - recvd), avg_rtt
        except (OSError, subprocess.TimeoutExpired):
            continue
    return 0, 0, None


def run_target(t: dict) -> dict:
    host = str(t["host"]).strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    port = int(t.get("port") or 0)
    mode = str(t.get("mode", "tcp")).lower()
    ipv6 = ":" in host or bool(t.get("ipv6", False))
    do_icmp = bool(t.get("icmp", True))

    if mode == "icmp":
        sent, lost, avg_rtt = probe_icmp(host, ipv6, int(t.get("icmp_count", 4)))
        ok = sent > 0 and lost < sent and avg_rtt is not None
        rtt = avg_rtt if ok else None
    else:
        ok, rtt = probe_tcp_or_echo(host, port, mode, ipv6, float(t.get("timeout", 3.0)))
        sent, lost, _ = probe_icmp(host, ipv6, int(t.get("icmp_count", 3))) if do_icmp else (0, 0, None)
    return {
        "ts": int(time.time()),
        "link_id": t["link_id"],
        "ok": ok,
        "rtt_ms": rtt,
        "icmp_sent": sent,
        "icmp_lost": lost,
    }


def main() -> None:
    cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    push_url, targets = fetch_cloud_targets(cfg)
    if not targets:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(targets))) as ex:
        samples = list(ex.map(run_target, targets))

    payload = json.dumps({"samples": samples}).encode("utf-8")
    req = urllib.request.Request(
        push_url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + cfg["push_token"],
            "User-Agent": "link-probe-py/2.1",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()


if __name__ == "__main__":
    main()
