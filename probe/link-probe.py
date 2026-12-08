#!/usr/bin/env python3
"""
Link-Topology Cloud-Synced Oneshot Probe Agent (Python 3 stdlib, 0 MB idle RAM).
- Pulls targets for `node_id` from GET /api/probe/config?node=<node_id>
- Falls back to cached targets (/var/cache/link-probe-targets.json) or static `targets`
- Supports TCP handshake RTT (mode="tcp"), 1-Byte TCP Echo RTT (mode="echo"), and ICMP ping
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CONFIG_PATH = Path(sys.argv[1] if len(sys.argv) > 1 else "/etc/link-probe.json")
CACHE_DIR = Path(os.environ.get("LINK_PROBE_CACHE_DIR", "/var/cache"))
CACHE_PATH = CACHE_DIR / "link-probe-targets.json"
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
NAT64_NETS = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


def _block_private_enabled(cfg: dict) -> bool:
    env_val = os.environ.get("LINK_PROBE_BLOCK_PRIVATE")
    if env_val is not None:
        return env_val.strip() == "1"
    return bool(cfg.get("block_private", False))


def _is_blocked_ip(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.split("%", 1)[0])
        for attr in ("ipv4_mapped", "sixtofour"):
            sub = getattr(ip, attr, None)
            if sub is not None and _is_blocked_ip(str(sub)):
                return True
        teredo = getattr(ip, "teredo", None)
        if isinstance(teredo, tuple) and any(sub is not None and _is_blocked_ip(str(sub)) for sub in teredo):
            return True
        if (
            not ip.is_global
            or ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_unspecified
            or ip.is_multicast
            or ip.is_reserved
        ):
            return True
        if ip.version == 4 and ip in CGNAT_NET:
            return True
        if ip.version == 6 and any(ip in net for net in NAT64_NETS):
            return True
        return False
    except ValueError:
        return True


def _write_interval_file(interval: object) -> None:
    interval_file = os.environ.get("LINK_PROBE_INTERVAL_FILE")
    if interval_file and type(interval) is int:
        try:
            Path(interval_file).write_text(f"{interval}\n", encoding="ascii")
        except OSError:
            pass


def fetch_cloud_targets(cfg: dict) -> tuple[str, list[dict]]:
    push_url = str(cfg.get("push_url", "")).strip()
    server_url = str(cfg.get("server_url", "")).strip().rstrip("/")
    node_id = str(cfg.get("node_id", "")).strip()
    token = str(cfg.get("push_token", "")).strip()

    if not server_url and push_url.endswith("/api/push"):
        server_url = push_url[:-9]

    cached = None
    if CACHE_PATH.exists():
        try:
            raw_cached = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
            if isinstance(raw_cached, dict) and isinstance(raw_cached.get("targets"), list):
                cached = raw_cached
        except Exception:
            cached = None

    if node_id and server_url and token:
        url = f"{server_url}/api/probe/config?node={urllib.parse.quote(node_id)}"
        headers = {
            "Authorization": "Bearer " + token,
            "User-Agent": "link-probe-py/2.2",
        }
        if cached and isinstance(cached.get("etag"), str) and cached["etag"]:
            headers["If-None-Match"] = cached["etag"]
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                resp_etag = str(resp.headers.get("ETag") or "").strip()
            targets = data.get("targets")
            if isinstance(targets, list):
                resolved_push = str(data.get("push_url") or push_url or f"{server_url}/api/push")
                interval = data.get("interval_seconds")
                _write_interval_file(interval)
                try:
                    CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
                    CACHE_PATH.write_text(
                        json.dumps({
                            "push_url": resolved_push,
                            "targets": targets,
                            "interval_seconds": interval,
                            "etag": resp_etag,
                        }, ensure_ascii=False),
                        encoding="utf-8",
                    )
                except Exception:
                    pass
                return resolved_push, targets
        except urllib.error.HTTPError as err:
            if err.code == 304 and cached is not None:
                _write_interval_file(cached.get("interval_seconds"))
                return str(cached.get("push_url") or push_url), cached["targets"]
            if cached is not None:
                return str(cached.get("push_url") or push_url), cached["targets"]
        except Exception:
            if cached is not None:
                return str(cached.get("push_url") or push_url), cached["targets"]

    return push_url or f"{server_url}/api/push", list(cfg.get("targets") or [])


def probe_tcp_or_echo(
    host: str,
    port: int,
    mode: str,
    ipv6: bool,
    timeout: float = 3.0,
    block_private: bool = False,
) -> tuple[bool, float | None]:
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    try:
        infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False, None

    deadline = time.perf_counter() + timeout
    for af, socktype, proto, _, sockaddr in infos:
        if block_private and _is_blocked_ip(sockaddr[0]):
            continue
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


def probe_icmp_dgram(
    host: str,
    ipv6: bool,
    count: int = 3,
    timeout: float = 1.5,
    block_private: bool = False,
) -> tuple[int, int, float | None] | None:
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    try:
        infos = socket.getaddrinfo(host, None, family, socket.SOCK_DGRAM)
    except (OSError, UnicodeError):
        return 0, 0, None
    if not infos:
        return 0, 0, None

    af, _, _, _, sockaddr = infos[0]
    ip = sockaddr[0]
    if block_private and _is_blocked_ip(ip):
        return 0, 0, None
    is_v6 = af == socket.AF_INET6
    proto = socket.IPPROTO_ICMPV6 if is_v6 else socket.IPPROTO_ICMP
    req_t, rep_t = (128, 129) if is_v6 else (8, 0)
    rtts: list[float] = []
    sent = 0
    sock = None
    try:
        sock = socket.socket(af, socket.SOCK_DGRAM, proto)
        sock.setblocking(False)
        seq_base = int(time.monotonic() * 1000) & 0x7FFF
        for i in range(count):
            if i > 0:
                time.sleep(0.12)
            seq = (seq_base + i) & 0xFFFF
            pkt = struct.pack("!BBHHH", req_t, 0, 0, 0, seq) + b"linkprobe"
            t0 = time.perf_counter()
            sock.sendto(pkt, (ip, 0, 0, 0) if is_v6 else (ip, 0))
            sent += 1
            deadline = t0 + timeout
            while True:
                rem = deadline - time.perf_counter()
                if rem <= 0:
                    break
                r, _, _ = select.select([sock], [], [], rem)
                if not r:
                    break
                data, _ = sock.recvfrom(512)
                if len(data) >= 8:
                    typ, _c, _ck, _id, rseq = struct.unpack("!BBHHH", data[:8])
                    if typ == rep_t and rseq == seq:
                        rtts.append(round((time.perf_counter() - t0) * 1000.0, 2))
                        break
    except (PermissionError, OSError):
        return None if sent == 0 else (sent, max(0, sent - len(rtts)), round(sum(rtts) / len(rtts), 2) if rtts else None)
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    avg_rtt = round(sum(rtts) / len(rtts), 2) if rtts else None
    return sent, max(0, sent - len(rtts)), avg_rtt


def probe_icmp(host: str, ipv6: bool, count: int = 3, block_private: bool = False) -> tuple[int, int, float | None]:
    if not host or host.startswith("-"):
        return 0, 0, None
    dgram_res = probe_icmp_dgram(host, ipv6, count=count, block_private=block_private)
    if dgram_res is not None:
        return dgram_res
    if block_private:
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET6 if ipv6 else socket.AF_INET, socket.SOCK_DGRAM)
            if not infos or any(_is_blocked_ip(info[4][0]) for info in infos):
                return 0, 0, None
        except (OSError, UnicodeError):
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


def run_target(t: dict, block_private: bool = False) -> dict:
    host = str(t["host"]).strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    port = int(t.get("port") or 0)
    mode = str(t.get("mode", "tcp")).lower()
    ipv6 = ":" in host or bool(t.get("ipv6", False))
    do_icmp = bool(t.get("icmp", True))

    if mode == "icmp":
        sent, lost, avg_rtt = probe_icmp(host, ipv6, int(t.get("icmp_count", 4)), block_private=block_private)
        ok = sent > 0 and lost < sent and avg_rtt is not None
        rtt = avg_rtt if ok else None
    else:
        ok, rtt = probe_tcp_or_echo(host, port, mode, ipv6, float(t.get("timeout", 3.0)), block_private=block_private)
        sent, lost, _ = probe_icmp(host, ipv6, int(t.get("icmp_count", 3)), block_private=block_private) if do_icmp else (0, 0, None)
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
    block_private = _block_private_enabled(cfg)
    push_url, targets = fetch_cloud_targets(cfg)
    if not targets:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(targets))) as ex:
        samples = list(ex.map(lambda t: run_target(t, block_private=block_private), targets))

    payload = json.dumps({"samples": samples}).encode("utf-8")
    req = urllib.request.Request(
        push_url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer " + cfg["push_token"],
            "User-Agent": "link-probe-py/2.2",
        },
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()


if __name__ == "__main__":
    main()
