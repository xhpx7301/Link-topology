#!/usr/bin/env python3
"""
Link-Topology — Lightweight Multi-Chain Network Topology Monitor.
Zero third-party dependencies (Python 3 standard library only).

Features:
  - Ingests probe batches via POST /api/push (Bearer token auth)
  - Serves cloud-synced probe configs via GET /api/probe/config (JSON or TSV)
  - Generates 10-minute signed one-click probe install/uninstall/echo scripts
  - Stores 7-day samples in SQLite (WAL mode)
  - Persists editable topology (chains, nodes, links, per-view layout) in topology.json
  - Built-in Web UI + Admin Management Panel with PBKDF2 cookie authentication
  - Sends WeCom + Telegram alerts with 5m sliding-window debounce and root-cause convergence
"""

from __future__ import annotations

import base64
import copy
import datetime as dt
import gzip
import hashlib
import hmac
import html
import http.cookies
import http.server
import ipaddress
import json
import math
import os
import re
import secrets
import shutil
import socket
import sqlite3
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from socketserver import ThreadingMixIn

APP_DIR = Path(os.environ.get("LINK_MONITOR_APP_DIR", str(Path(__file__).resolve().parent)))
CONFIG_PATH = Path(os.environ.get("LINK_MONITOR_CONFIG", "/etc/link-monitor/config.json"))
TOPOLOGY_PATH = Path(os.environ.get("LINK_MONITOR_TOPOLOGY", "/etc/link-monitor/topology.json"))
DATA_DIR = Path(os.environ.get("LINK_MONITOR_DATA_DIR", "/var/lib/link-monitor"))
DB_PATH = DATA_DIR / "metrics.db"
BACKUP_DIR = DATA_DIR / "backups"
INDEX_HTML = APP_DIR / "index.html"
PROBE_DIR = APP_DIR / "probe"

CST = dt.timezone(dt.timedelta(hours=8))

VALID_FLAGS = {
    "AE", "AR", "AT", "AU", "BE", "BR", "CA", "CH", "CL", "CN", "CO", "CZ", "DE",
    "DK", "EG", "ES", "EU", "FI", "FR", "GB", "HK", "ID", "IE", "IL", "IN", "IT",
    "JP", "KR", "LU", "MO", "MX", "MY", "NG", "NL", "NO", "NZ", "PH", "PK", "PL",
    "PT", "RU", "SA", "SE", "SG", "TH", "TR", "TW", "UA", "UN", "US", "VN", "ZA",
}
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")
TEST_POINT_COLUMN = -1
TOPOLOGY_LAYOUT_VERSION = 2
DEFAULT_TRUSTED_PROXY_CIDRS = ("127.0.0.0/8", "::1/128")

# Generic starter topology used ONLY on brand-new installations when topology.json does not exist
DEFAULT_CHAINS: list[dict] = [
    {"id": "tunnel", "name": "专线链路"},
    {"id": "direct", "name": "直连均衡"},
]

DEFAULT_NODES: dict[str, dict] = {
    "entry-cn":   {"id": "entry-cn",   "name": "国内前置",   "flag": "CN", "role": "入口", "sub": "200M · 前置转发机",      "ip": "10.0.*.*",  "col": 0, "entry": True,  "chains": ["all", "tunnel"]},
    "entry-hk":   {"id": "entry-hk",   "name": "香港入口",   "flag": "HK", "role": "入口", "sub": "均衡 · 香港中转入口",     "ip": "10.1.*.*",  "col": 0, "entry": True,  "chains": ["all", "direct"]},
    "relay-ix":   {"id": "relay-ix",   "name": "跨境专线",   "flag": "HK", "role": "专线", "sub": "IX · 深港传输通道",       "ip": "10.2.*.*",  "col": 1, "entry": False, "chains": ["all", "tunnel"]},
    "landing-hk": {"id": "landing-hk", "name": "香港落地",   "flag": "HK", "role": "落地", "sub": "主力 · 香港落地节点",     "ip": "10.3.*.*",  "col": 3, "entry": False, "chains": ["all", "tunnel", "direct"]},
    "landing-jp": {"id": "landing-jp", "name": "东京落地",   "flag": "JP", "role": "落地", "sub": "JP · 日本出站节点",       "ip": "10.4.*.*",  "col": 3, "entry": False, "chains": ["all", "direct"]},
}

DEFAULT_LINKS: list[dict] = [
    {"id": "cn-ix",  "src": "entry-cn", "dst": "relay-ix",   "chain": "tunnel", "method": "穿透测速", "port": "18707", "probeHost": "", "probePort": 18707, "probeMode": "echo", "probeIpv6": False, "probeIcmp": True, "warnMs": 45, "errMs": 100, "staleSec": 180, "alertEnabled": True, "note": "示例跨境专线 1B Echo 穿透测速"},
    {"id": "ix-hk",  "src": "relay-ix", "dst": "landing-hk", "chain": "tunnel", "method": "TCPing",   "port": "443",   "probeHost": "", "probePort": 443,   "probeMode": "tcp",  "probeIpv6": False, "probeIcmp": True, "warnMs": 45, "errMs": 100, "staleSec": 180, "alertEnabled": True, "note": "示例专线出口至香港落地"},
    {"id": "hk-hk",  "src": "entry-hk", "dst": "landing-hk", "chain": "direct", "method": "TCPing",   "port": "443",   "probeHost": "", "probePort": 443,   "probeMode": "tcp",  "probeIpv6": False, "probeIcmp": True, "warnMs": 45, "errMs": 100, "staleSec": 180, "alertEnabled": True, "note": "示例直连至香港落地"},
    {"id": "hk-jp",  "src": "entry-hk", "dst": "landing-jp", "chain": "direct", "method": "TCPing",   "port": "443",   "probeHost": "", "probePort": 443,   "probeMode": "tcp",  "probeIpv6": False, "probeIcmp": True, "warnMs": 90, "errMs": 160, "staleSec": 180, "alertEnabled": True, "note": "示例直连至东京落地"},
]

RANGE_SECONDS = {"30m": 1800, "1h": 3600, "6h": 21600, "24h": 86400}

DB_LOCK = threading.Lock()
ALERT_LOCK = threading.Lock()
TOPO_LOCK = threading.Lock()
CFG_LOCK = threading.Lock()
HB_LOCK = threading.Lock()
BACKUP_LOCK = threading.Lock()
WECOM_TOKEN_LOCK = threading.Lock()
LATEST_LOCK = threading.Lock()
LOGIN_LOCK = threading.Lock()

CONFIG_CACHE: dict = {}
TOPOLOGY_STATE: dict = {
    "layoutVersion": TOPOLOGY_LAYOUT_VERSION,
    "chains": copy.deepcopy(DEFAULT_CHAINS),
    "nodes": copy.deepcopy(DEFAULT_NODES),
    "links": copy.deepcopy(DEFAULT_LINKS),
    "layout": {},
    "previousLayout": {},
    "layoutPreferences": {},
}
NODE_HEARTBEATS: dict[str, dict] = {}
LATEST_SAMPLE_CACHE: dict[str, dict] = {}
LATEST_CACHE_READY = False
LOGIN_FAILURES: dict[str, list[int]] = {}
WECOM_TOKEN_CACHE: dict[str, tuple[str, float]] = {}
CACHE_LOCK = threading.Lock()
PAYLOAD_CACHE: dict[tuple[str, bool], tuple[float, dict]] = {}
PAYLOAD_GENERATION = 0
INDEX_CACHE: dict[str, object] = {"mtime": 0.0, "raw": b"", "gz": b"", "etag": ""}


def invalidate_payload_cache() -> None:
    global PAYLOAD_GENERATION
    with CACHE_LOCK:
        PAYLOAD_GENERATION += 1
        PAYLOAD_CACHE.clear()


def get_index_cached() -> tuple[bytes, bytes, str]:
    st = INDEX_HTML.stat()
    mtime = st.st_mtime
    with CACHE_LOCK:
        if INDEX_CACHE["mtime"] == mtime and INDEX_CACHE["raw"]:
            return INDEX_CACHE["raw"], INDEX_CACHE["gz"], INDEX_CACHE["etag"]  # type: ignore[return-value]
        raw = INDEX_HTML.read_bytes()
        gz = gzip.compress(raw, compresslevel=6)
        etag = f'"{hashlib.sha256(raw).hexdigest()[:16]}"'
        INDEX_CACHE["mtime"] = mtime
        INDEX_CACHE["raw"] = raw
        INDEX_CACHE["gz"] = gz
        INDEX_CACHE["etag"] = etag
        return raw, gz, etag


def load_config() -> dict:
    global CONFIG_CACHE
    with CFG_LOCK:
        CONFIG_CACHE = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        return copy.deepcopy(CONFIG_CACHE)


def save_config(cfg: dict) -> None:
    global CONFIG_CACHE
    with CFG_LOCK:
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = CONFIG_PATH.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_PATH)
        CONFIG_CACHE = copy.deepcopy(cfg)
    invalidate_payload_cache()


def get_config() -> dict:
    with CFG_LOCK:
        return copy.deepcopy(CONFIG_CACHE)


def _mask_host_display(host: str) -> str:
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.version == 4:
        return ".".join(str(address).split(".")[:2]) + ".*.*"
    return ":".join(address.exploded.split(":")[:2]) + ":*:*" if not address.scope_id else "IPv6"


def _normalize_display_ip(value: object) -> str:
    ip = str(value or "").strip()
    # Preserve masked values in existing topologies and mask any stored literals.
    if ip == "IPv6" or ("*" in ip and re.fullmatch(r"[0-9A-Fa-f.:*]{1,40}", ip)):
        return ip
    return _mask_host_display(ip.strip("[]"))


def _display_ip_family(ip: str) -> str:
    return "ipv6" if ip == "IPv6" or ":" in ip else "ipv4"


def _display_ips(data: object, *, strict: bool = False) -> dict:
    if not isinstance(data, dict):
        if strict:
            raise ValueError("展示地址格式无效")
        return {}
    ips = {}
    for family in ("ipv4", "ipv6"):
        value = data.get(family)
        if value in (None, "") or isinstance(value, str) and not value.strip():
            continue
        ip = _normalize_display_ip(value) if isinstance(value, str) else ""
        if strict and "*" in ip:
            if family == "ipv4":
                match = re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.\*\.\*", ip)
                if not match or any(int(octet) > 255 for octet in match.groups()):
                    ip = ""
            elif not re.fullmatch(r"[0-9a-fA-F]{1,4}:[0-9a-fA-F]{1,4}:\*:\*", ip):
                ip = ""
        if ip and _display_ip_family(ip) == family:
            ips[family] = ip
        elif strict:
            raise ValueError(f"请输入有效的 {family.upper()} 地址或脱敏前缀")
    return ips


def _node_ip_fields(ips: dict, display_ips: dict) -> dict:
    effective = {**ips, **display_ips}
    return {"ips": ips, "displayIps": display_ips, "ip": effective.get("ipv4") or effective.get("ipv6", "")}


def _single_display_ip(ip: str) -> dict:
    return {_display_ip_family(ip): ip} if ip else {}


TARGET_FIELDS = ("targetHost", "targetPort", "targetMode", "targetIpv6", "targetIcmp")
ICMP_METHODS = {"ICMP", "ICMP6", "反向ICMP", "三网ICMP", "三网ICMP6"}
TCP_METHODS = {"TCPing", "TCPing6", "三网TCPing", "三网TCPing6"}
LINK_ALERT_MODES = ("standard", "adaptive", "consecutive", "observe")
DEFAULT_LINK_OUTAGE_FAILURES = 4
LINK_PROBE_FIELDS = ("probeHost", "probePort", "probeMode", "probeIpv6", "probeIcmp")
ADAPTIVE_BASELINE_WINDOW_SEC = 21600
ADAPTIVE_HARD_ERR_MS = 1000.0
CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
NAT64_NETS = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))


def is_forbidden_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    for attr in ("ipv4_mapped", "sixtofour"):
        sub = getattr(address, attr, None)
        if sub is not None and is_forbidden_ip(sub):
            return True
    teredo = getattr(address, "teredo", None)
    if isinstance(teredo, tuple):
        if any(sub is not None and is_forbidden_ip(sub) for sub in teredo):
            return True
    if (
        not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
    ):
        return True
    if address.version == 4 and address in CGNAT_NET:
        return True
    if address.version == 6 and any(address in net for net in NAT64_NETS):
        return True
    return False


def _validate_target_ssrf(host: str, address: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> None:
    if not host:
        return
    if address is not None:
        if is_forbidden_ip(address):
            raise ValueError("已启用防 SSRF 限制：不允许填写内网、回环、链路本地或保留 IP")
        return
    if host.lower() in ("localhost", "localhost.localdomain") or host.lower().endswith(".localhost"):
        raise ValueError("已启用防 SSRF 限制：不允许使用本地主机名")
    try:
        infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
    except OSError:
        return
    for info in infos:
        raw_ip = info[4][0].split("%", 1)[0]
        try:
            resolved = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if is_forbidden_ip(resolved):
            raise ValueError("已启用防 SSRF 限制：目标域名解析到内网、回环或保留 IP")


def _parse_probe_host(
    value: object,
    *,
    allow_empty: bool = False,
    check_ssrf: bool = False,
) -> tuple[str, bool | None]:
    host = str(value or "").strip()
    bracketed = host.startswith("[") and host.endswith("]")
    if bracketed:
        host = host[1:-1]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address:
        valid = not bracketed or address.version == 6
        if address.version == 6 and address.scope_id:
            valid = bool(re.fullmatch(r"[a-zA-Z0-9_.-]+", address.scope_id))
    elif host:
        labels = host.removesuffix(".").split(".")
        label_pattern = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
        valid = (not bracketed and not re.fullmatch(r"[0-9.]+", host)
                 and all(re.fullmatch(label_pattern, label) for label in labels))
    else:
        valid = allow_empty and not bracketed
    if not valid or len(host) > 128:
        raise ValueError("请输入有效的 IPv4、IPv6 或域名，端口请单独填写")
    if check_ssrf:
        _validate_target_ssrf(host, address)
    return host, address.version == 6 if address is not None else None


def _target_settings(data: dict, *, allow_empty: bool = False, check_ssrf: bool | None = None) -> dict:
    if check_ssrf is None:
        check_ssrf = not allow_empty and bool(get_config().get("block_private_probe_targets", False))
    host, literal_ipv6 = _parse_probe_host(data.get("targetHost"), allow_empty=allow_empty, check_ssrf=check_ssrf)
    ipv6 = bool(data.get("targetIpv6", False)) if literal_ipv6 is None else literal_ipv6
    mode = data.get("targetMode", "tcp")
    if mode not in ("tcp", "icmp"):
        raise ValueError("探测模式须为 TCPing 或 ICMP")
    port = 0
    if mode == "tcp":
        try:
            port = int(str(data.get("targetPort", 443)))
        except ValueError:
            pass
        if not 1 <= port <= 65535:
            raise ValueError("TCPing 探测端口须为 1–65535 的整数")
    return {"targetHost": host, "targetPort": port, "targetMode": mode,
            "targetIpv6": ipv6, "targetIcmp": bool(data.get("targetIcmp", True))}


def _link_probe_settings(data: dict, *, allow_empty: bool = False, check_ssrf: bool | None = None) -> dict:
    if check_ssrf is None:
        check_ssrf = bool(get_config().get("block_private_probe_targets", False))
    host, literal_ipv6 = _parse_probe_host(data.get("probeHost"), allow_empty=allow_empty, check_ssrf=check_ssrf)
    ipv6 = bool(data.get("probeIpv6", False)) if literal_ipv6 is None else literal_ipv6
    mode = data["probeMode"]
    if mode not in ("tcp", "echo", "icmp"):
        raise ValueError("探测模式须为 TCPing、1B Echo 或 ICMP")
    port = 0
    if mode != "icmp":
        try:
            port = int(str(data.get("probePort", 443)))
        except ValueError:
            pass
        if not 1 <= port <= 65535:
            raise ValueError("TCPing 或 1B Echo 探测端口须为 1–65535 的整数")
    return {"probeHost": host, "probeMode": mode, "probePort": port, "probeIpv6": ipv6,
            "probeIcmp": bool(data.get("probeIcmp", True))}


def _is_reverse_probe(link: dict, node_id: str) -> bool:
    return (link["src"] == node_id and not link.get("mirror_of")
            and bool(link.get("probeNode")) and link["probeNode"] != node_id)


def _is_active_probe(link: dict) -> bool:
    return not (link.get("mirror_of") or link.get("probePaused"))


def _link_probe_key(link: dict) -> str:
    # Keep the probe, sample and alert identity stable when the display ID changes.
    return link.get("probeKey") or link["id"]


def _link_ids(links: list[dict]) -> set[str]:
    return {identifier for link in links for identifier in (link["id"], _link_probe_key(link))}


def _resolve_link_probe_node(nodes: dict, src: str, dst: str, requested: str) -> str:
    if requested:
        if requested not in nodes or nodes[requested].get("kind") == "target":
            raise ValueError("请选择一台 VPS 执行探测")
        return requested
    if nodes[src].get("kind") != "target":
        return ""
    if nodes[dst].get("kind") == "target":
        raise ValueError("两端均为公共客户端，请指定一台 VPS 执行探测")
    return dst


def _target_link_settings(node: dict) -> dict:
    host, port, mode, ipv6, icmp = (node[key] for key in TARGET_FIELDS)
    method = ("三网ICMP" if mode == "icmp" else "三网TCPing") + ("6" if ipv6 else "")
    return {"probeHost": host, "probePort": port, "probeMode": mode, "probeIpv6": ipv6,
            "probeIcmp": icmp, "port": "ICMP" if mode == "icmp" else str(port), "method": method}


def _infer_reverse_probe_chain(topology: dict, node: dict, vps_ids: list[str]) -> str:
    chains = topology["chains"]
    node_chains = set(node.get("chains", []))
    direct = next((c["id"] for c in chains if c["id"] in node_chains), None)
    if direct:
        return direct
    vps_sets = [
        {c for c in topology["nodes"][vid].get("chains", []) if c != "all"}
        for vid in vps_ids if vid in topology["nodes"]
    ]
    if vps_sets:
        common = set.intersection(*vps_sets)
        shared = next((c["id"] for c in chains if c["id"] in common), None)
        if shared:
            return shared
        union = set.union(*vps_sets)
        any_vps = next((c["id"] for c in chains if c["id"] in union), None)
        if any_vps:
            return any_vps
    return chains[0]["id"]


def _add_reverse_probe_links(topology: dict, node: dict, vps_ids: list[str],
                             warn_ms: int = 220, err_ms: int = 350) -> None:
    if not vps_ids:
        return
    chain = _infer_reverse_probe_chain(topology, node, vps_ids)
    if chain not in node["chains"]:
        node["chains"].append(chain)
    links = topology["links"]
    used_ids = _link_ids(links)
    settings = _target_link_settings(node)
    nid = node["id"]
    for vps_id in vps_ids:
        base = re.sub(r"[^a-z0-9_-]", "", f"{nid[:14]}-{vps_id[:14]}".lower())
        lid, suffix = base, 2
        while lid in used_ids:
            lid = f"{base[:28]}-{suffix}"
            suffix += 1
        used_ids.add(lid)
        links.append({
            "id": lid, "src": nid, "dst": vps_id, "chain": chain, "probeNode": vps_id,
            **settings, "warnMs": warn_ms, "errMs": err_ms, "staleSec": 180,
            "alertEnabled": True, "note": "",
        })
        vps_chains = topology["nodes"][vps_id]["chains"]
        if chain not in vps_chains:
            vps_chains.append(chain)


def _update_reverse_probe_bindings(topology: dict, node: dict, enable: list[str], pause: list[str]) -> dict:
    by_vps: dict[str, list[dict]] = {}
    for link in topology["links"]:
        if _is_reverse_probe(link, node["id"]):
            by_vps.setdefault(link["probeNode"], []).append(link)
    paused = resumed = 0
    new_vps = []
    for vps_id in pause:
        for link in by_vps.get(vps_id, []):
            if _is_active_probe(link):
                link["probePaused"] = True
                paused += 1
    for vps_id in enable:
        existing = by_vps.get(vps_id, [])
        if not existing:
            new_vps.append(vps_id)
        elif not any(_is_active_probe(link) for link in existing):
            for link in existing:
                link.pop("probePaused", None)
                resumed += 1
    _add_reverse_probe_links(topology, node, new_vps)
    return {"createdLinks": len(new_vps), "pausedLinks": paused, "resumedLinks": resumed}


def _normalize_layout_positions(positions: dict, nodes: dict) -> dict[str, dict[str, float]]:
    clean = {}
    for nid, pos in positions.items():
        if nid not in nodes or not isinstance(pos, dict):
            continue
        try:
            x, y = float(pos["x"]), float(pos["y"])
        except (KeyError, ValueError, TypeError, OverflowError):
            continue
        if math.isfinite(x) and math.isfinite(y):
            clean[nid] = {"x": round(max(12.0, x), 1), "y": round(max(12.0, y), 1)}
    return clean


def _layout_maps(topology: dict):
    yield from topology["layout"].values()
    yield from topology["previousLayout"].values()


LAYOUT_STYLES = ("crossings", "near", "order")


def _normalize_layout_preference(raw: dict, nodes: dict) -> dict:
    style = raw.get("style")
    priority = raw.get("priority")
    return {
        "style": style if style in LAYOUT_STYLES else LAYOUT_STYLES[0],
        "priority": list(dict.fromkeys(
            nid for nid in priority if isinstance(nid, str) and nid in nodes
        )) if isinstance(priority, list) else [],
    }


def _has_previous_layout(topology: dict, chain: str) -> bool:
    previous = topology["previousLayout"].get(chain)
    return previous is not None and previous != topology["layout"].get(chain, {})


def _set_group_layout(topology: dict, chain: str, positions: dict) -> bool:
    layout = topology["layout"]
    current = layout.get(chain, {})
    if current == positions:
        return False
    topology["previousLayout"][chain] = current
    if positions:
        layout[chain] = positions
    else:
        layout.pop(chain, None)
    return True


def _node_column(value: object, default: int) -> int:
    try:
        return max(TEST_POINT_COLUMN, min(4, int(value)))
    except (ValueError, TypeError, OverflowError):
        return default


def _node_role(value: object, default: str) -> str:
    role = str(value).strip()[:24] or default
    return "客户端" if role in ("测速点", "监测点") else role


def _normalize_topology(data: dict) -> dict:
    legacy_layout = data.get("layoutVersion", 1) == 1
    chains_raw = data.get("chains") if isinstance(data.get("chains"), list) else None
    chains: list[dict] = []
    seen_ch = set()
    if chains_raw:
        for c in chains_raw:
            if not isinstance(c, dict):
                continue
            cid = str(c.get("id", "")).strip().lower()
            cname = str(c.get("name", cid)).strip()[:24] or cid
            if not cid or cid == "all" or not SLUG_RE.match(cid) or cid in seen_ch:
                continue
            seen_ch.add(cid)
            chains.append({"id": cid, "name": cname})
    if not chains:
        # Backward compatibility: infer chains from existing links if migrating from older topology.json
        inferred_names = {"ix": "深港 IX 专线", "cdt": "CDT 香港均衡", "v6nat": "V6VPS & NAT"}
        raw_links_scan = data.get("links") if isinstance(data.get("links"), list) else []
        for l in raw_links_scan:
            if isinstance(l, dict):
                cid = str(l.get("chain", "")).strip().lower()
                if cid and cid != "all" and cid not in seen_ch and SLUG_RE.match(cid):
                    seen_ch.add(cid)
                    chains.append({"id": cid, "name": inferred_names.get(cid, cid)})
    if not chains:
        chains = copy.deepcopy(DEFAULT_CHAINS)

    valid_chain_ids = {c["id"] for c in chains}
    valid_all_chains = {"all"} | valid_chain_ids
    fallback_chain = chains[0]["id"]

    nodes_raw = data.get("nodes") if isinstance(data.get("nodes"), dict) else copy.deepcopy(DEFAULT_NODES)
    links_raw = data.get("links") if isinstance(data.get("links"), list) else copy.deepcopy(DEFAULT_LINKS)
    nodes: dict[str, dict] = {}
    for nid, n in nodes_raw.items():
        if not isinstance(n, dict) or not nid:
            continue
        flag = str(n.get("flag", "HK")).upper()
        if flag not in VALID_FLAGS:
            flag = "HK"
        ch_list = n.get("chains") if isinstance(n.get("chains"), list) else ["all"]
        chains_clean = [c for c in ch_list if c in valid_all_chains]
        if "all" not in chains_clean:
            chains_clean.insert(0, "all")
        role_str = _node_role(n.get("role", ""), "节点")
        kind = str(n.get("kind", "target" if role_str == "客户端" else "server")).strip().lower()
        if kind not in ("server", "target"):
            kind = "server"
        default_col = TEST_POINT_COLUMN if kind == "target" and not legacy_layout else 0
        stored_col = _node_column(n.get("col"), default_col)
        # Legacy test points shared the entrance column and its left edge.
        col = TEST_POINT_COLUMN if legacy_layout and kind == "target" and stored_col == 0 else stored_col
        ips = _display_ips(n["ips"]) if "ips" in n else _single_display_ip(_normalize_display_ip(n.get("ip")))
        display_ips = _display_ips(n.get("displayIps"))
        node_obj = {
            "id": nid,
            "name": str(n.get("name", nid)).strip()[:40] or nid,
            "kind": kind,
            "flag": flag,
            "role": role_str,
            "sub": str(n.get("sub", "")).strip()[:80],
            **_node_ip_fields(ips, display_ips),
            "col": col,
            "entry": bool(n.get("entry", stored_col == 0)),
            "alertEnabled": bool(n.get("alertEnabled", True)),
            "chains": chains_clean,
        }
        if kind == "target":
            try:
                node_obj.update(_target_settings(n, allow_empty=True, check_ssrf=False))
            except ValueError:
                node_obj.update(_target_settings({}, allow_empty=True, check_ssrf=False))
        nodes[nid] = node_obj

    links: list[dict] = []
    seen_lids = set()
    for l in links_raw:
        if not isinstance(l, dict):
            continue
        lid = str(l.get("id", "")).strip()
        src = str(l.get("src", "")).strip()
        dst = str(l.get("dst", "")).strip()
        if not lid or lid in seen_lids or src not in nodes or dst not in nodes:
            continue
        seen_lids.add(lid)
        warn_ms = max(1, int(l.get("warnMs", 45)))
        err_ms = max(warn_ms, int(l.get("errMs", 100)))
        stale_sec = max(60, int(l.get("staleSec", 180)))
        chain = str(l.get("chain", fallback_chain)).strip().lower()
        if chain not in valid_chain_ids:
            chain = fallback_chain
        method = str(l.get("method", "TCPing")).strip()[:20] or "TCPing"
        port_str = str(l.get("port", "443")).strip()[:16] or "443"
        try:
            probe_port = int(l.get("probePort", int(re.sub(r"\D", "", port_str) or "443")))
        except (ValueError, TypeError):
            probe_port = 443
        probe_port = max(0, min(65535, probe_port))
        probe_host = str(l.get("probeHost", "")).strip()[:128]
        probe_node = str(l.get("probeNode", "")).strip()[:40]
        if probe_node and probe_node not in nodes:
            probe_node = ""
        probe_mode = str(l.get("probeMode", "echo" if method in ("1B Echo", "穿透测速") else ("icmp" if method in ICMP_METHODS else "tcp"))).strip().lower()
        if probe_mode not in ("tcp", "echo", "icmp"):
            probe_mode = "tcp"
        probe_ipv6 = bool(l.get("probeIpv6", (":" in probe_host) or (method in ICMP_METHODS | TCP_METHODS and method.endswith("6"))))
        try:
            probe_host, literal_ipv6 = _parse_probe_host(probe_host, allow_empty=True)
        except ValueError:
            literal_ipv6 = None
        if literal_ipv6 is not None:
            probe_ipv6 = literal_ipv6
        probe_icmp = bool(l.get("probeIcmp", True))

        item = {
            "id": lid,
            "src": src,
            "dst": dst,
            "chain": chain,
            "method": method,
            "port": port_str,
            "probeNode": probe_node,
            "probeHost": probe_host,
            "probePort": probe_port,
            "probeMode": probe_mode,
            "probeIpv6": probe_ipv6,
            "probeIcmp": probe_icmp,
            "warnMs": warn_ms,
            "errMs": err_ms,
            "staleSec": stale_sec,
            "alertEnabled": bool(l.get("alertEnabled", True)),
            "note": str(l.get("note", "")).strip()[:240],
        }
        if l.get("mirror_of"):
            item["mirror_of"] = str(l["mirror_of"])
        else:
            if l.get("probePaused") is True:
                item["probePaused"] = True
            if isinstance(l.get("probeKey"), str):
                item["probeKey"] = l["probeKey"].strip()
            mode = l.get("alertMode")
            if mode in ("adaptive", "consecutive", "observe"):
                item["alertMode"] = mode
            if mode == "consecutive":
                count = l.get("alertConsecutiveFailures")
                item["alertConsecutiveFailures"] = count if type(count) is int and 1 <= count <= 10 else DEFAULT_LINK_OUTAGE_FAILURES
            revision = l.get("alertPolicyRev")
            if isinstance(revision, str) and re.fullmatch(r"[a-f0-9]{16}", revision):
                item["alertPolicyRev"] = revision
                since = l.get("alertPolicySince")
                if type(since) is int and since > 0:
                    item["alertPolicySince"] = since
        links.append(item)

    valid_real = {l["id"] for l in links if not l.get("mirror_of")}
    links = [l for l in links if not l.get("mirror_of") or l["mirror_of"] in valid_real]
    reserved_ids = {l["id"] for l in links}
    for link in links:
        key = link.pop("probeKey", "")
        if key and key not in reserved_ids:
            link["probeKey"] = key
            reserved_ids.add(key)

    # Older topologies stored these settings on each reverse link.
    for nid, n in nodes.items():
        if n["kind"] != "target":
            continue
        if not n["targetHost"]:
            for link in links:
                if not _is_reverse_probe(link, nid) or link["probeMode"] == "echo" or not link["probeHost"]:
                    continue
                try:
                    n.update(_target_settings({key: link[key.replace("target", "probe", 1)] for key in TARGET_FIELDS}, check_ssrf=False))
                except ValueError:
                    continue
                break
        if n["targetHost"]:
            n.update(_node_ip_fields(_single_display_ip(_mask_host_display(n["targetHost"])), n["displayIps"]))

    layouts: dict[str, dict] = {"layout": {}, "previousLayout": {}}
    for key, views in layouts.items():
        raw = data.get(key)
        if not isinstance(raw, dict):
            continue
        for ch, cmap in raw.items():
            if ch in valid_all_chains and isinstance(cmap, dict):
                clean_map = _normalize_layout_positions(cmap, nodes)
                if clean_map or key == "previousLayout":
                    views[ch] = clean_map

    raw_preferences = data.get("layoutPreferences")
    preferences = {
        chain: _normalize_layout_preference(pref, nodes)
        for chain, pref in raw_preferences.items() if chain in valid_all_chains and isinstance(pref, dict)
    } if isinstance(raw_preferences, dict) else {}
    return {"layoutVersion": TOPOLOGY_LAYOUT_VERSION, "chains": chains, "nodes": nodes, "links": links,
            "layoutPreferences": preferences, **layouts}


def _save_topology_unlocked(topology: dict | None = None) -> None:
    global TOPOLOGY_STATE
    if topology is None:
        topology = TOPOLOGY_STATE
    TOPOLOGY_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = TOPOLOGY_PATH.with_suffix(".json.tmp")
    raw = json.dumps(topology, ensure_ascii=False, indent=2) + "\n"
    tmp.write_text(raw, encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, TOPOLOGY_PATH)
    TOPOLOGY_STATE = topology
    invalidate_payload_cache()


def load_topology() -> dict:
    global TOPOLOGY_STATE
    with TOPO_LOCK:
        if TOPOLOGY_PATH.exists():
            try:
                loaded = json.loads(TOPOLOGY_PATH.read_text(encoding="utf-8"))
                TOPOLOGY_STATE = _normalize_topology(loaded)
                return copy.deepcopy(TOPOLOGY_STATE)
            except Exception as exc:
                print(f"[topology] failed to load {TOPOLOGY_PATH}, using starter template: {exc}", flush=True)
        TOPOLOGY_STATE = _normalize_topology({
            "chains": copy.deepcopy(DEFAULT_CHAINS),
            "nodes": copy.deepcopy(DEFAULT_NODES),
            "links": copy.deepcopy(DEFAULT_LINKS),
            "layout": {},
        })
        try:
            _save_topology_unlocked()
        except Exception as exc:
            print(f"[topology] failed to write initial {TOPOLOGY_PATH}: {exc}", flush=True)
        return copy.deepcopy(TOPOLOGY_STATE)


def get_topology_snapshot() -> dict:
    with TOPO_LOCK:
        return copy.deepcopy(TOPOLOGY_STATE)


def record_probe_ip(node_id: str, masked_ip: str) -> None:
    if not masked_ip:
        return
    with TOPO_LOCK:
        node = TOPOLOGY_STATE["nodes"].get(node_id)
        family = _display_ip_family(masked_ip)
        if not node or node.get("kind") == "target" or node["ips"].get(family) == masked_ip:
            return
        topology = copy.deepcopy(TOPOLOGY_STATE)
        ips = {**node["ips"], family: masked_ip}
        topology["nodes"][node_id].update(_node_ip_fields(ips, node["displayIps"]))
        try:
            _save_topology_unlocked(topology)
        except OSError as exc:
            print(f"[topology] failed to save detected probe IP: {exc}", flush=True)


def record_heartbeat(node_id: str, kind: str, agent: str = "", client_ip: str = "") -> None:
    if not node_id:
        return
    now = int(time.time())
    ip_changed = False
    with HB_LOCK:
        entry = NODE_HEARTBEATS.setdefault(node_id, {"lastConfigTs": 0, "lastPushTs": 0, "agent": ""})
        if kind == "config":
            entry["lastConfigTs"] = now
        elif kind == "push":
            entry["lastPushTs"] = now
        if agent:
            entry["agent"] = agent[:32]
        if client_ip:
            family = "ipv6" if ":" in client_ip else "ipv4"
            detected = entry.setdefault("detectedIps", {})
            if detected.get(family) != client_ip:
                detected[family] = client_ip
                ip_changed = True
    if ip_changed:
        invalidate_payload_cache()


def hash_password(password: str, salt: str) -> str:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000)
    return dk.hex()


def verify_password(password: str, cfg: dict) -> bool:
    expected = cfg.get("web_password_hash", "")
    salt = cfg.get("web_password_salt", "")
    if not expected or not salt:
        return False
    return hmac.compare_digest(hash_password(password, salt), expected)


def make_session_cookie(cfg: dict) -> str:
    exp = int(time.time()) + 86400 * 30
    user = str(cfg.get("web_username", "admin")).strip() or "admin"
    payload = f"{user}:{exp}"
    sig = hmac.new(cfg["session_secret"].encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_session_cookie(token: str, cfg: dict) -> bool:
    if not token:
        return False
    parts = token.split(":")
    if len(parts) != 3:
        return False
    user, exp_str, sig = parts
    expected_user = str(cfg.get("web_username", "admin")).strip() or "admin"
    if not hmac.compare_digest(user, expected_user):
        return False
    try:
        exp = int(exp_str)
    except ValueError:
        return False
    if exp < int(time.time()):
        return False
    payload = f"{user}:{exp_str}"
    expected = hmac.new(cfg["session_secret"].encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


def sign_install_params(kind: str, node: str, port: int, exp: int, cfg: dict) -> str:
    msg = f"inst:{kind}:{node}:{port}:{exp}".encode("utf-8")
    return hmac.new(cfg["session_secret"].encode("utf-8"), msg, hashlib.sha256).hexdigest()[:32]


def verify_install_params(kind: str, node: str, port: int, exp_str: str, sig: str, cfg: dict) -> bool:
    try:
        exp = int(exp_str)
    except (ValueError, TypeError):
        return False
    if exp < int(time.time()):
        return False
    expected = sign_install_params(kind, node, port, exp, cfg)
    return hmac.compare_digest(str(sig or ""), expected)


def db_connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def init_db() -> None:
    with DB_LOCK:
        conn = db_connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS samples (
                    ts INTEGER NOT NULL,
                    link_id TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    rtt_ms REAL,
                    icmp_sent INTEGER NOT NULL DEFAULT 0,
                    icmp_lost INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_samples_link_ts ON samples(link_id, ts);
                CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);

                CREATE TABLE IF NOT EXISTS alert_state (
                    key TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    bad_streak INTEGER NOT NULL DEFAULT 0,
                    ok_streak INTEGER NOT NULL DEFAULT 0,
                    last_alert_ts INTEGER NOT NULL DEFAULT 0,
                    last_level TEXT NOT NULL DEFAULT 'ok',
                    alert_started_ts INTEGER NOT NULL DEFAULT 0,
                    last_sample_ts INTEGER NOT NULL DEFAULT 0,
                    mute_until INTEGER NOT NULL DEFAULT 0,
                    policy_revision TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS tg_callback_keys (
                    token TEXT PRIMARY KEY,
                    alert_key TEXT NOT NULL,
                    updated_at INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS app_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS alert_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    level TEXT NOT NULL,
                    event_key TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_alert_events_ts ON alert_events(ts);

                CREATE TABLE IF NOT EXISTS ix_failover (
                    node_id TEXT PRIMARY KEY,
                    reported_at INTEGER NOT NULL,
                    status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ix_switch_commands (
                    node_id TEXT PRIMARY KEY,
                    id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    state TEXT NOT NULL
                );
                """
            )
            try:
                conn.execute("ALTER TABLE alert_state ADD COLUMN alert_started_ts INTEGER NOT NULL DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE alert_state ADD COLUMN last_sample_ts INTEGER NOT NULL DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE alert_state ADD COLUMN policy_revision TEXT NOT NULL DEFAULT ''")
            except sqlite3.OperationalError:
                pass
            try:
                conn.execute("ALTER TABLE alert_state ADD COLUMN mute_until INTEGER NOT NULL DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            conn.commit()
            latest_rows = conn.execute(
                """
                SELECT s.link_id, s.ts, s.ok, s.rtt_ms
                FROM samples s
                INNER JOIN (SELECT link_id, MAX(ts) AS mts FROM samples GROUP BY link_id) m
                  ON s.link_id = m.link_id AND s.ts = m.mts
                """
            ).fetchall()
        finally:
            conn.close()
    global LATEST_CACHE_READY
    with LATEST_LOCK:
        LATEST_SAMPLE_CACHE.clear()
        for lid, ts, ok, rtt_ms in latest_rows:
            LATEST_SAMPLE_CACHE[lid] = {"ts": ts, "ok": ok, "rtt_ms": rtt_ms}
        LATEST_CACHE_READY = True


def log_alert_event(level: str, event_key: str, title: str, detail: str, duration_sec: int = 0) -> None:
    now = int(time.time())
    with DB_LOCK:
        conn = db_connect()
        try:
            conn.execute(
                "INSERT INTO alert_events(ts, level, event_key, title, detail, duration_sec) VALUES (?, ?, ?, ?, ?, ?)",
                (now, level, event_key, title[:160], detail[:500], max(0, int(duration_sec))),
            )
            conn.commit()
        finally:
            conn.close()


def list_alert_events(limit: int = 100) -> list[dict]:
    limit = max(1, min(300, int(limit)))
    with DB_LOCK:
        conn = db_connect()
        try:
            rows = conn.execute(
                "SELECT id, ts, level, event_key, title, detail, duration_sec FROM alert_events ORDER BY ts DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        finally:
            conn.close()
    return [
        {
            "id": r[0],
            "ts": r[1],
            "ts_cst": dt.datetime.fromtimestamp(r[1], CST).strftime("%m/%d %H:%M:%S"),
            "level": r[2],
            "key": r[3],
            "title": r[4],
            "detail": r[5],
            "durationSec": r[6],
        }
        for r in rows
    ]


def record_ix_failover(node_id: str, status: dict, result: dict | None = None) -> dict | None:
    now = int(time.time())
    command = None
    with DB_LOCK:
        conn = db_connect()
        try:
            previous_row = conn.execute("SELECT status FROM ix_failover WHERE node_id = ?", (node_id,)).fetchone()
            previous = json.loads(previous_row[0]) if previous_row else {}
            events = []
            if previous and previous["active"] != status["active"]:
                to_backup = status["active"] == "backup"
                events.append(("warning" if to_backup else "recover", "IX 已切到备线" if to_backup else "IX 已回到主线",
                               status["backup_name"] if to_backup else status["primary_name"]))
            if status["decision"] == "both-down" and previous.get("decision") != "both-down":
                events.append(("error", "IX 主备线路均异常", f"{status['primary_name']} / {status['backup_name']}"))
            conn.executemany("INSERT INTO alert_events(ts, level, event_key, title, detail) VALUES (?, ?, ?, ?, ?)",
                             [(now, level, f"ix:{node_id}", title, detail) for level, title, detail in events])
            conn.execute("""
                INSERT INTO ix_failover(node_id, reported_at, status) VALUES (?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET reported_at = excluded.reported_at, status = excluded.status
            """, (node_id, now, json.dumps(status, ensure_ascii=False)))
            if status["manual_enabled"]:
                if result:
                    conn.execute("""
                        UPDATE ix_switch_commands SET state = ? WHERE node_id = ? AND id = ? AND state = 'pending'
                        AND (? != 'applied' OR target = ?)
                    """, (result["state"], node_id, result["id"], result["state"], status["active"]))
                row = conn.execute("""
                    SELECT id, target, expires_at FROM ix_switch_commands
                    WHERE node_id = ? AND state = 'pending' AND expires_at > ?
                """, (node_id, now)).fetchone()
                if row:
                    command = dict(zip(("id", "target", "expires_at"), row))
            conn.commit()
        finally:
            conn.close()
    invalidate_payload_cache()
    return command


def list_ix_failover(now: int) -> list[dict]:
    with DB_LOCK:
        conn = db_connect()
        try:
            rows = conn.execute("""
                SELECT s.node_id, s.reported_at, s.status, c.target, c.state, c.expires_at
                FROM ix_failover AS s LEFT JOIN ix_switch_commands AS c USING (node_id)
                ORDER BY s.node_id
            """).fetchall()
        finally:
            conn.close()
    return [{**json.loads(status), "node_id": node, "reported_at": reported_at, "stale": now - reported_at > 45,
             "command": {"target": target, "state": "expired" if state == "pending" and expires_at <= now else state}
             if target else None}
            for node, reported_at, status, target, state, expires_at in rows]


def queue_ix_switch(node_id: str, target: str) -> None:
    now = int(time.time())
    with DB_LOCK:
        conn = db_connect()
        try:
            row = conn.execute("SELECT reported_at, status FROM ix_failover WHERE node_id = ?", (node_id,)).fetchone()
            if not row or now - row[0] > 45:
                raise ValueError("前置状态已过期，请等待新的探测上报")
            status = json.loads(row[1])
            if status["mode"] != "auto" or not status.get("manual_enabled"):
                raise ValueError("前置尚未启用后台切换")
            if status["active"] == target:
                raise ValueError("当前已在使用这条线路")
            if status[f"{target}_health"] != "up" or (target == "primary" and not status["return_ready"]):
                raise ValueError("目标线路尚未达到健康确认条件")
            if conn.execute("""
                SELECT 1 FROM ix_switch_commands WHERE node_id = ? AND state = 'pending' AND expires_at > ?
            """, (node_id, now)).fetchone():
                raise ValueError("已有切换请求正在等待前置确认")
            conn.execute("""
                INSERT INTO ix_switch_commands(node_id, id, target, expires_at, state) VALUES (?, ?, ?, ?, 'pending')
                ON CONFLICT(node_id) DO UPDATE SET id = excluded.id, target = excluded.target,
                    expires_at = excluded.expires_at, state = excluded.state
            """, (node_id, secrets.token_hex(16), target, now + 30))
            conn.commit()
        finally:
            conn.close()
    invalidate_payload_cache()


def prune_old_samples() -> None:
    cfg = get_config()
    retention_days = int(cfg.get("retention_days", 7))
    cutoff = int(time.time()) - retention_days * 86400
    event_cutoff = int(time.time()) - 30 * 86400
    with DB_LOCK:
        conn = db_connect()
        try:
            conn.execute("DELETE FROM samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM alert_events WHERE ts < ?", (event_cutoff,))
            conn.commit()
        finally:
            conn.close()


def _ensure_latest_cache() -> dict[str, dict]:
    global LATEST_CACHE_READY
    with LATEST_LOCK:
        if LATEST_CACHE_READY:
            return dict(LATEST_SAMPLE_CACHE)
    with DB_LOCK:
        conn = db_connect()
        try:
            latest_rows = conn.execute(
                """
                SELECT s.link_id, s.ts, s.ok, s.rtt_ms
                FROM samples s
                INNER JOIN (SELECT link_id, MAX(ts) AS mts FROM samples GROUP BY link_id) m
                  ON s.link_id = m.link_id AND s.ts = m.mts
                """
            ).fetchall()
        finally:
            conn.close()
    with LATEST_LOCK:
        if not LATEST_CACHE_READY:
            LATEST_SAMPLE_CACHE.clear()
            for lid, ts, ok, rtt_ms in latest_rows:
                LATEST_SAMPLE_CACHE[lid] = {"ts": ts, "ok": ok, "rtt_ms": rtt_ms}
            LATEST_CACHE_READY = True
        return dict(LATEST_SAMPLE_CACHE)


def _delete_alert_state_keys(keys: list[str]) -> None:
    clean = [k for k in keys if k]
    if not clean:
        return
    with DB_LOCK:
        conn = db_connect()
        try:
            conn.executemany("DELETE FROM alert_state WHERE key = ?", [(k,) for k in clean])
            conn.executemany("DELETE FROM tg_callback_keys WHERE alert_key = ?", [(k,) for k in clean])
            conn.commit()
        finally:
            conn.close()


def insert_samples(rows: list[tuple]) -> None:
    with DB_LOCK:
        conn = db_connect()
        try:
            conn.executemany(
                "INSERT INTO samples(ts, link_id, ok, rtt_ms, icmp_sent, icmp_lost) VALUES (?, ?, ?, ?, ?, ?)",
                rows,
            )
            conn.commit()
        finally:
            conn.close()
    with LATEST_LOCK:
        for ts, link_id, ok, rtt_ms, _, _ in rows:
            prev = LATEST_SAMPLE_CACHE.get(link_id)
            if prev is None or ts >= prev["ts"]:
                LATEST_SAMPLE_CACHE[link_id] = {"ts": ts, "ok": ok, "rtt_ms": rtt_ms}
    invalidate_payload_cache()


LATENCY_MODE_LABELS = {
    "median_5m": "5分中位",
    "p75_5m": "5分P75",
    "ratio_5m": "5分超阈占比",
    "avg_90s": "90s均值",
}

PROBE_INTERVALS = range(15, 121, 15)
DEFAULT_PROBE_INTERVAL = 30


def get_probe_interval(cfg: dict) -> int:
    interval = cfg.get("probe_interval_seconds")
    return interval if type(interval) is int and interval in PROBE_INTERVALS else DEFAULT_PROBE_INTERVAL


def get_alert_policy(cfg: dict) -> dict:
    acfg = cfg.get("alert", {}) if isinstance(cfg, dict) else {}
    latency_mode = str(acfg.get("latency_mode", "median_5m") or "median_5m")
    if latency_mode not in LATENCY_MODE_LABELS:
        latency_mode = "median_5m"
    warn_fail_pct = round(max(1.0, min(100.0, float(acfg.get("warn_fail_pct", 12.0)))), 2)
    err_fail_pct = round(max(warn_fail_pct, min(100.0, float(acfg.get("err_fail_pct", 30.0)))), 2)
    warn_icmp_pct = round(max(1.0, min(100.0, float(acfg.get("warn_icmp_pct", 15.0)))), 2)
    err_icmp_pct = round(max(warn_icmp_pct, min(100.0, float(acfg.get("err_icmp_pct", 30.0)))), 2)
    raw_offline = int(acfg.get("node_offline_seconds", 300))
    node_offline_seconds = 0 if raw_offline <= 0 else max(60, min(86400, raw_offline))
    return {
        "enabled": bool(acfg.get("enabled", True)),
        "wecom": bool(acfg.get("wecom", False)),
        "telegram": bool(acfg.get("telegram", False)),
        "fail_streak": max(1, min(20, int(acfg.get("fail_streak", 4)))),
        "recover_streak": max(1, min(20, int(acfg.get("recover_streak", 3)))),
        "cooldown_seconds": max(60, min(86400, int(acfg.get("cooldown_seconds", 1800)))),
        "root_cause_min_links": max(2, min(20, int(acfg.get("root_cause_min_links", 2)))),
        "node_offline_seconds": node_offline_seconds,
        "latency_mode": latency_mode,
        "latency_min_samples": max(1, min(20, int(acfg.get("latency_min_samples", 3)))),
        "latency_ratio_pct": round(max(10.0, min(100.0, float(acfg.get("latency_ratio_pct", 60.0)))), 2),
        "consec_fail_error": max(1, min(10, int(acfg.get("consec_fail_error", 2)))),
        "fail_min_samples": max(1, min(30, int(acfg.get("fail_min_samples", 4)))),
        "warn_fail_pct": warn_fail_pct,
        "err_fail_pct": err_fail_pct,
        "icmp_min_sent": max(3, min(100, int(acfg.get("icmp_min_sent", 12)))),
        "warn_icmp_pct": warn_icmp_pct,
        "err_icmp_pct": err_icmp_pct,
    }


def _link_alert_enabled(link: dict, nodes: dict[str, dict]) -> bool:
    if not link.get("alertEnabled", True):
        return False
    for nid in (link.get("src"), link.get("dst"), link.get("probeNode")):
        if nid and nid in nodes and not nodes[nid].get("alertEnabled", True):
            return False
    return True


def _eval_latency(
    meta: dict,
    current_rtt: float | None,
    recent_5m_ok_rtts: list[float],
    policy: dict,
) -> tuple[str, float | None, float | None]:
    mode = policy["latency_mode"]
    min_samples = policy["latency_min_samples"]
    vals = sorted(recent_5m_ok_rtts)
    n = len(vals)
    if n < min_samples:
        return "ok", None, None

    if mode == "avg_90s":
        if current_rtt is None:
            return "ok", None, None
        eval_rtt = round(float(current_rtt), 1)
        lvl = "error" if eval_rtt >= meta["errMs"] else ("warning" if eval_rtt >= meta["warnMs"] else "ok")
        return lvl, eval_rtt, None

    mid = vals[n // 2] if (n % 2 == 1) else ((vals[n // 2 - 1] + vals[n // 2]) / 2.0)
    if mode == "median_5m":
        eval_rtt = round(mid, 1)
        lvl = "error" if eval_rtt >= meta["errMs"] else ("warning" if eval_rtt >= meta["warnMs"] else "ok")
        return lvl, eval_rtt, None

    if mode == "p75_5m":
        eval_rtt = round(vals[min(n - 1, int(n * 0.75))], 1)
        lvl = "error" if eval_rtt >= meta["errMs"] else ("warning" if eval_rtt >= meta["warnMs"] else "ok")
        return lvl, eval_rtt, None

    # mode == "ratio_5m"
    ratio_req = policy["latency_ratio_pct"]
    err_pct = round(sum(1 for v in vals if v >= meta["errMs"]) * 100.0 / n, 1)
    warn_pct = round(sum(1 for v in vals if v >= meta["warnMs"]) * 100.0 / n, 1)
    eval_rtt = round(mid, 1)
    if err_pct >= ratio_req:
        return "error", eval_rtt, err_pct
    if warn_pct >= ratio_req:
        return "warning", eval_rtt, warn_pct
    return "ok", eval_rtt, warn_pct


def _compute_adaptive_baseline(rtts: list[float]) -> dict | None:
    """Compute P20 floor + IQR jitter adaptive thresholds (matching 6h/5m baseline model)."""
    s = sorted(float(v) for v in rtts if v is not None and math.isfinite(float(v)) and float(v) > 0)
    if not s:
        return None
    n = len(s)

    def pct(q: float) -> float:
        idx = min(n - 1, max(0, int((n - 1) * q)))
        return s[idx]

    b = pct(0.20)
    iqr = max(0.0, pct(0.75) - pct(0.25))
    d_warn = min(80.0, max(4.0, 0.35 * b + 1.5, 3.0 * iqr))
    d_bad = min(160.0, max(8.0, 0.75 * b + 3.0, 6.0 * iqr))
    err_ms = min(ADAPTIVE_HARD_ERR_MS, round(b + d_bad, 1))
    warn_ms = min(round(err_ms - 1.0, 1), round(b + d_warn, 1))
    return {
        "base": round(b, 1),
        "iqr": round(iqr, 1),
        "warnMs": max(1.0, warn_ms),
        "errMs": max(2.0, err_ms),
        "samples": n,
    }


def classify_link(
    meta: dict,
    current_rtt: float | None,
    recent_5m_ok_rtts: list[float],
    consec_fail: int,
    recent_fail_pct: float,
    recent_total: int,
    recent_icmp_loss_pct: float,
    recent_icmp_sent: int,
    is_stale: bool,
    has_data: bool,
    policy: dict,
    baseline: dict | None = None,
) -> tuple[str, float | None, float | None]:
    if not has_data or is_stale:
        return "unknown", None, None
    mode = meta.get("alertMode")
    if mode == "observe":
        return "observing", None, None
    if mode == "consecutive":
        required = meta.get("alertConsecutiveFailures", DEFAULT_LINK_OUTAGE_FAILURES)
        return ("error" if consec_fail >= required else "ok"), None, None
    eff_meta = meta
    if mode == "adaptive" and baseline is not None:
        eff_meta = {**meta, "warnMs": baseline["warnMs"], "errMs": baseline["errMs"]}
    lat_lvl, eval_rtt, exceed_pct = _eval_latency(eff_meta, current_rtt, recent_5m_ok_rtts, policy)
    if mode == "adaptive" and current_rtt is not None and float(current_rtt) >= ADAPTIVE_HARD_ERR_MS:
        lat_lvl = "error"
    eff_tcp_fail = recent_fail_pct if recent_total >= policy["fail_min_samples"] else 0.0
    eff_icmp_loss = recent_icmp_loss_pct if recent_icmp_sent >= policy["icmp_min_sent"] else 0.0
    if (
        consec_fail >= policy["consec_fail_error"]
        or eff_tcp_fail >= policy["err_fail_pct"]
        or eff_icmp_loss >= policy["err_icmp_pct"]
        or lat_lvl == "error"
    ):
        return "error", eval_rtt, exceed_pct
    if (
        eff_tcp_fail >= policy["warn_fail_pct"]
        or eff_icmp_loss >= policy["warn_icmp_pct"]
        or lat_lvl == "warning"
    ):
        return "warning", eval_rtt, exceed_pct
    return "ok", eval_rtt, exceed_pct


def node_label(nodes: dict[str, dict], nid: str) -> str:
    n = nodes.get(nid)
    return n["name"] if n else nid


def _recent_icmp_summary(link: dict, precision: int) -> str:
    if not link["icmpEnabled"]:
        return "ICMP 已关闭"
    if not link["recentIcmpSent"]:
        return "ICMP 暂无样本"
    return f"ICMP 丢包 {link['recentIcmpLoss']:.{precision}f}%"


def compute_topology_payload(range_key: str, is_admin: bool = True, use_cache: bool = True) -> dict:
    cache_key = (range_key, is_admin)
    with CACHE_LOCK:
        generation = PAYLOAD_GENERATION
        if use_cache:
            hit = PAYLOAD_CACHE.get(cache_key)
            if hit and (time.monotonic() - hit[0]) < 3.0:
                return hit[1]

    topo = get_topology_snapshot()
    cfg = get_config()
    policy = get_alert_policy(cfg)
    chains = topo["chains"]
    nodes = topo["nodes"]
    links = topo["links"]
    layout = topo["layout"]
    real_links = [l for l in links if _is_active_probe(l)]

    win_sec = RANGE_SECONDS.get(range_key, 1800)
    now = int(time.time())
    since = now - win_sec
    recent_5m = now - 300
    recent_90s = now - 90

    adaptive_keys = [_link_probe_key(l) for l in real_links if l.get("alertMode") == "adaptive"]
    latest_map = _ensure_latest_cache()
    baseline_rtts: dict[str, list[float]] = {k: [] for k in adaptive_keys}
    with DB_LOCK:
        conn = db_connect()
        try:
            rows = conn.execute(
                "SELECT ts, link_id, ok, rtt_ms, icmp_sent, icmp_lost FROM samples WHERE ts >= ? ORDER BY ts ASC",
                (since,),
            ).fetchall()
            if adaptive_keys and win_sec < ADAPTIVE_BASELINE_WINDOW_SEC:
                placeholders = ",".join("?" for _ in adaptive_keys)
                b_rows = conn.execute(
                    f"SELECT link_id, rtt_ms FROM samples WHERE ts >= ? AND ok = 1 AND rtt_ms IS NOT NULL AND link_id IN ({placeholders})",
                    (now - ADAPTIVE_BASELINE_WINDOW_SEC, *adaptive_keys),
                ).fetchall()
                for b_lid, b_rtt in b_rows:
                    if b_lid in baseline_rtts:
                        baseline_rtts[b_lid].append(float(b_rtt))
        finally:
            conn.close()

    by_link: dict[str, list[tuple]] = {_link_probe_key(l): [] for l in real_links}
    for r in rows:
        if r[1] in by_link:
            by_link[r[1]].append(r)
    if adaptive_keys and win_sec >= ADAPTIVE_BASELINE_WINDOW_SEC:
        cutoff_6h = now - ADAPTIVE_BASELINE_WINDOW_SEC
        for k in adaptive_keys:
            baseline_rtts[k] = [float(p[3]) for p in by_link[k] if p[0] >= cutoff_6h and p[2] == 1 and p[3] is not None]

    computed: dict[str, dict] = {}
    for meta in real_links:
        lid = meta["id"]
        probe_key = _link_probe_key(meta)
        pts = by_link[probe_key]
        last = latest_map.get(probe_key)
        has_data = last is not None
        is_stale = (not has_data) or ((now - last["ts"]) > meta.get("staleSec", 180))

        total_probes = len(pts)
        failed_probes = sum(1 for p in pts if p[2] == 0)
        win_fail_pct = round((failed_probes / total_probes) * 100.0, 2) if total_probes else 0.0

        recent_pts = [p for p in pts if p[0] >= recent_5m]
        recent_total = len(recent_pts)
        recent_failed = sum(1 for p in recent_pts if p[2] == 0)
        recent_fail_pct = round((recent_failed / recent_total) * 100.0, 2) if recent_total else 0.0

        icmp_enabled = meta.get("probeMode") == "icmp" or meta.get("probeIcmp", True)
        icmp_sent = sum(p[4] for p in pts) if icmp_enabled else 0
        icmp_lost = sum(p[5] for p in pts) if icmp_sent else 0
        icmp_loss_pct = round((icmp_lost / icmp_sent) * 100.0, 2) if icmp_sent else 0.0

        recent_icmp_sent = sum(p[4] for p in recent_pts) if icmp_sent else 0
        recent_icmp_lost = sum(p[5] for p in recent_pts) if recent_icmp_sent else 0
        recent_icmp_loss_pct = round((recent_icmp_lost / recent_icmp_sent) * 100.0, 2) if recent_icmp_sent else 0.0

        ok_rtts = [float(p[3]) for p in pts if p[2] == 1 and p[3] is not None]
        recent_90_rtts = [float(p[3]) for p in pts if p[0] >= recent_90s and p[2] == 1 and p[3] is not None]
        recent_5m_ok_rtts = [float(p[3]) for p in recent_pts if p[2] == 1 and p[3] is not None]
        consec_fail = 0
        for p in reversed(pts):
            if p[2] == 0:
                consec_fail += 1
            else:
                break

        if is_stale or not has_data:
            current_rtt = None
        elif last["ok"] == 0:
            current_rtt = None
        elif recent_90_rtts:
            current_rtt = round(sum(recent_90_rtts) / len(recent_90_rtts), 1)
        elif last["rtt_ms"] is not None:
            current_rtt = round(float(last["rtt_ms"]), 1)
        else:
            current_rtt = None

        if ok_rtts:
            s_rtts = sorted(ok_rtts)
            avg_rtt = round(sum(ok_rtts) / len(ok_rtts), 1)
            min_rtt = round(s_rtts[0], 1)
            max_rtt = round(s_rtts[-1], 1)
            p95_rtt = round(s_rtts[min(len(s_rtts) - 1, int(len(s_rtts) * 0.95))], 1)
            if len(ok_rtts) >= 2:
                diffs = [abs(ok_rtts[i] - ok_rtts[i - 1]) for i in range(1, len(ok_rtts))]
                jitter_rtt = round(sum(diffs) / len(diffs), 1)
            else:
                jitter_rtt = 0.0
        else:
            avg_rtt = min_rtt = max_rtt = p95_rtt = jitter_rtt = None

        sla_pct = round(((total_probes - failed_probes) / total_probes) * 100.0, 2) if total_probes else None

        buckets = 60
        series: list[dict] = []
        if pts:
            step = max(1, len(pts) / buckets)
            idx = 0.0
            while int(idx) < len(pts):
                chunk = pts[int(idx):max(int(idx) + 1, int(idx + step))]
                c_rtts = [float(p[3]) for p in chunk if p[2] == 1 and p[3] is not None]
                ts_mid = chunk[-1][0]
                series.append({
                    "ts": ts_mid,
                    "rtt": round(sum(c_rtts) / len(c_rtts), 1) if c_rtts else None,
                })
                idx += step

        baseline = None
        baseline_mode = ""
        if meta.get("alertMode") == "adaptive":
            rtts_6h = baseline_rtts.get(probe_key, [])
            if len(rtts_6h) >= 6:
                baseline = _compute_adaptive_baseline(rtts_6h)
                baseline_mode = "6h"
            elif len(recent_5m_ok_rtts) >= 3:
                baseline = _compute_adaptive_baseline(recent_5m_ok_rtts)
                baseline_mode = "5m"
            else:
                baseline_mode = "fallback"

        status, eval_rtt, exceed_pct = classify_link(
            meta, current_rtt, recent_5m_ok_rtts, consec_fail,
            recent_fail_pct, recent_total,
            recent_icmp_loss_pct, recent_icmp_sent,
            is_stale, has_data, policy,
            baseline=baseline,
        )

        extra_adaptive = {}
        if meta.get("alertMode") == "adaptive":
            extra_adaptive["baselineMode"] = baseline_mode
            if baseline is not None:
                extra_adaptive.update({
                    "baselineMs": baseline["base"],
                    "baselineIqr": baseline["iqr"],
                    "adaptiveWarnMs": baseline["warnMs"],
                    "adaptiveErrMs": baseline["errMs"],
                })

        computed[lid] = {
            **meta,
            "status": status,
            "current": current_rtt,
            "evalRtt": eval_rtt,
            "exceedPct": exceed_pct,
            "consecFail": consec_fail,
            "avg": avg_rtt,
            "min": min_rtt,
            "max": max_rtt,
            "p95": p95_rtt,
            "jitter": jitter_rtt,
            "sla": sla_pct,
            "tcpFail": win_fail_pct,
            "recentFail": recent_fail_pct,
            "failedProbes": failed_probes,
            "totalProbes": total_probes,
            "icmpEnabled": icmp_enabled,
            "icmpLoss": icmp_loss_pct,
            "recentIcmpLoss": recent_icmp_loss_pct,
            "recentIcmpSent": recent_icmp_sent,
            "icmpLost": icmp_lost,
            "icmpSent": icmp_sent,
            "lastTs": last["ts"] if last else 0,
            "isStale": is_stale,
            "series": series,
            **extra_adaptive,
        }

    out_links = []
    for meta in links:
        if meta.get("mirror_of"):
            base = computed.get(meta["mirror_of"])
            if not base:
                continue
            out_links.append({**base, **meta, "isMirror": True})
        elif meta["id"] in computed:
            out_links.append({**computed[meta["id"]], "isMirror": False})

    # Merge probe heartbeats with latest DB push timestamps per executing probe node
    with HB_LOCK:
        hb_copy = copy.deepcopy(NODE_HEARTBEATS)
    for l in computed.values():
        owner = l.get("probeNode") or l["src"]
        if l["lastTs"]:
            ent = hb_copy.setdefault(owner, {"lastConfigTs": 0, "lastPushTs": 0, "agent": ""})
            if l["lastTs"] > ent.get("lastPushTs", 0):
                ent["lastPushTs"] = l["lastTs"]

    err_by_dst: dict[str, list[dict]] = {}
    runner_links: dict[str, list[dict]] = {}
    for l in computed.values():
        eff_alert = _link_alert_enabled(l, nodes)
        if l["status"] == "error" and eff_alert:
            err_by_dst.setdefault(l["dst"], []).append(l)
        if eff_alert:
            runner = l.get("probeNode") or l["src"]
            if runner in nodes and nodes[runner].get("kind") != "target":
                runner_links.setdefault(runner, []).append(l)

    min_rc = policy["root_cause_min_links"]
    active_alerts = []
    node_offline_sec = policy["node_offline_seconds"]
    if node_offline_sec > 0:
        for runner, r_links in runner_links.items():
            last_push = max(
                int(hb_copy.get(runner, {}).get("lastPushTs") or 0),
                max((int(x.get("lastTs") or 0) for x in r_links), default=0),
            )
            if last_push > 0 and (now - last_push) >= node_offline_sec:
                active_alerts.append({
                    "level": "error",
                    "type": "node_offline",
                    "target": runner,
                    "message": f"探针节点 {node_label(nodes, runner)} 已失联（{_fmt_duration(now - last_push)} 未上报数据）",
                })
    converged_dsts = set()
    for dst, items in err_by_dst.items():
        if len(items) >= min_rc:
            converged_dsts.add(dst)
            srcs = " / ".join(sorted({node_label(nodes, x["src"]) for x in items}))
            dst_name = node_label(nodes, dst)
            active_alerts.append({
                "level": "error",
                "type": "root_cause",
                "target": dst,
                "message": f"根因收敛：{len(items)} 条上游链路（{srcs}）同时指向 {dst_name} 异常，疑似目标节点不可达",
            })
    for l in computed.values():
        if l["status"] in ("error", "warning") and _link_alert_enabled(l, nodes) and l["dst"] not in converged_dsts:
            rtt_s = "超时" if l["current"] is None else f"{l['current']} ms"
            src_name = node_label(nodes, l["src"])
            dst_name = node_label(nodes, l["dst"])
            active_alerts.append({
                "level": l["status"],
                "type": "link",
                "target": l["id"],
                "message": f"链路 {src_name} → {dst_name} {('异常' if l['status']=='error' else '告警')}：当前 {rtt_s}，近 5 分钟失败率 {l['recentFail']:.1f}%，{_recent_icmp_summary(l, 1)}",
            })

    uicfg = cfg.get("ui", {})
    ui_settings = {
        "theme": str(uicfg.get("theme", "dark") or "dark"),
        "bgImage": str(uicfg.get("bg_image", "")),
        "bgOpacity": float(uicfg.get("bg_opacity", 0.35)),
        "bgBlur": int(uicfg.get("bg_blur", 2)),
        "flowAnim": bool(uicfg.get("flow_anim", True)),
        "flowSpeed": float(uicfg.get("flow_speed", 0.6)),
    }

    if not is_admin:
        # Fully sanitize IPs, ports, technical notes, and probe targets for public read-only view
        sanitized_nodes = {}
        for nid, n in nodes.items():
            cn = dict(n)
            cn["ip"] = ""
            cn.pop("ips", None)
            cn.pop("displayIps", None)
            for tk in TARGET_FIELDS:
                cn.pop(tk, None)
            raw_sub = str(cn.get("sub", "")).split("·")[0].strip()
            if n.get("targetHost"):
                endpoint = re.escape(n["targetHost"])
                raw_sub = re.sub(rf"(?:\[{endpoint}\]|{endpoint})(?::\d{{1,5}})?", "", raw_sub, flags=re.IGNORECASE)
            raw_sub = re.sub(r"\b\d{1,3}(?:\.[*\d]{1,3}){3}\b", "", raw_sub)
            raw_sub = re.sub(r":\d{2,5}\b", "", raw_sub).strip()
            cn["sub"] = raw_sub
            sanitized_nodes[nid] = cn
        sanitized_links = []
        for l in out_links:
            c = dict(l)
            c["isEcho"] = (l.get("probeMode") == "echo")
            c["isReverseSub"] = bool(l.get("probeNode") and l.get("probeNode") == l.get("dst"))
            for secret_k in ("probeNode", "probeHost", "probePort", "probeMode", "probeIpv6", "probeIcmp", "probeKey",
                             "alertPolicyRev", "alertPolicySince"):
                c.pop(secret_k, None)
            c["port"] = ""
            c["note"] = ""
            sanitized_links.append(c)
        res_ro = {
            "now": now,
            "now_cst": dt.datetime.fromtimestamp(now, CST).strftime("%m/%d %H:%M:%S"),
            "range": range_key,
            "readonly": True,
            "ui": ui_settings,
            "chains": chains,
            "nodes": sanitized_nodes,
            "links": sanitized_links,
            "layout": layout,
            "alerts": active_alerts,
        }
        with CACHE_LOCK:
            if generation == PAYLOAD_GENERATION:
                PAYLOAD_CACHE[cache_key] = (time.monotonic(), res_ro)
        return res_ro

    acfg = cfg.get("alert", {})
    safe_alert_settings = dict(policy)

    alert_channels = {
        "tgConfigured": bool(str(acfg.get("telegram_bot_token", "")).strip() and (acfg.get("telegram_chat_ids") or [])),
        "tgHasToken": bool(str(acfg.get("telegram_bot_token", "")).strip()),
        "tgChatIds": ",".join(str(x) for x in (acfg.get("telegram_chat_ids") or [])),
        "tgApiBase": str(acfg.get("telegram_api_base") or "https://api.telegram.org"),
        "wecomConfigured": bool(
            str(acfg.get("wecom_corp_id", "")).strip()
            and str(acfg.get("wecom_secret", "")).strip()
            and int(acfg.get("wecom_agent_id") or 0) > 0
        ),
        "wecomHasSecret": bool(str(acfg.get("wecom_secret", "")).strip()),
        "wecomCorpId": str(acfg.get("wecom_corp_id", "")),
        "wecomAgentId": int(acfg.get("wecom_agent_id") or 0),
        "wecomProxyBase": str(acfg.get("wecom_proxy_base") or "https://qyapi.weixin.qq.com"),
        "wecomToUser": str(acfg.get("wecom_to_user") or "@all"),
    }

    bcfg = cfg.get("backup", {})
    backup_settings = {
        "enabled": bool(bcfg.get("enabled", True)),
        "interval_hours": int(bcfg.get("interval_hours", 24)),
        "retention_count": int(bcfg.get("retention_count", 14)),
        "include_db": bool(bcfg.get("include_db", True)),
        "telegram_push": bool(bcfg.get("telegram_push", False)),
    }

    previous_layout = {chain: positions for chain, positions in topo["previousLayout"].items()
                       if _has_previous_layout(topo, chain)}
    res_adm = {
        "now": now,
        "now_cst": dt.datetime.fromtimestamp(now, CST).strftime("%m/%d %H:%M:%S"),
        "range": range_key,
        "readonly": False,
        "publicReadonly": bool(cfg.get("public_readonly", False)),
        "blockPrivateTargets": bool(cfg.get("block_private_probe_targets", False)),
        "domain": cfg.get("domain", ""),
        "username": str(cfg.get("web_username", "admin")).strip() or "admin",
        "chains": chains,
        "nodes": nodes,
        "links": out_links,
        "pausedReverseLinks": [l for l in links if l.get("probePaused")],
        "layout": layout,
        "restorableLayouts": list(previous_layout),
        "previousLayout": previous_layout,
        "layoutPreferences": topo.get("layoutPreferences", {}),
        "heartbeats": hb_copy,
        "probeIntervalSeconds": get_probe_interval(cfg),
        "ixFailover": [item for item in list_ix_failover(now) if item["node_id"] in nodes],
        "alertSettings": safe_alert_settings,
        "alertChannels": alert_channels,
        "backupSettings": backup_settings,
        "ui": ui_settings,
        "alerts": active_alerts,
    }
    with CACHE_LOCK:
        if generation == PAYLOAD_GENERATION:
            PAYLOAD_CACHE[cache_key] = (time.monotonic(), res_adm)
    return res_adm


ALERT_MUTE_SECONDS = 86400
TG_CALLBACK_RE = re.compile(r"^(m1d|unm):([0-9a-f]{16})$")


def _alert_callback_token(alert_key: str) -> str:
    """Return a short fixed-length token within Telegram's 64-byte callback_data limit."""
    return hashlib.sha256(alert_key.encode("utf-8")).hexdigest()[:16]


def _register_tg_callback_key(alert_key: str, now: int | None = None) -> str:
    token = _alert_callback_token(alert_key)
    ts = int(time.time()) if now is None else int(now)
    with DB_LOCK:
        conn = db_connect()
        try:
            conn.execute(
                """
                INSERT INTO tg_callback_keys(token, alert_key, updated_at) VALUES (?, ?, ?)
                ON CONFLICT(token) DO UPDATE SET alert_key=excluded.alert_key, updated_at=excluded.updated_at
                """,
                (token, alert_key, ts),
            )
            conn.commit()
        finally:
            conn.close()
    return token


def _resolve_tg_callback_key(token: str) -> str:
    with DB_LOCK:
        conn = db_connect()
        try:
            row = conn.execute("SELECT alert_key FROM tg_callback_keys WHERE token = ?", (token,)).fetchone()
            if row:
                return str(row[0])
            for (k,) in conn.execute("SELECT key FROM alert_state").fetchall():
                if _alert_callback_token(str(k)) == token:
                    return str(k)
            return ""
        finally:
            conn.close()


def _meta_get(key: str, default: str = "") -> str:
    with DB_LOCK:
        conn = db_connect()
        try:
            row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
            return str(row[0]) if row else default
        finally:
            conn.close()


def _meta_set(key: str, value: str) -> None:
    with DB_LOCK:
        conn = db_connect()
        try:
            conn.execute(
                "INSERT INTO app_meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            conn.commit()
        finally:
            conn.close()


def _telegram_api(method: str, payload: dict, acfg: dict, timeout: int = 12) -> dict:
    token, _, api_base = _resolve_telegram_creds(acfg)
    if not token:
        raise ValueError("Telegram Bot Token 未配置")
    url = f"{api_base}/bot{token}/{method}"
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=raw, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _tg_mute_keyboard(token: str, mute_until: int = 0) -> dict:
    if mute_until > 0:
        until_str = dt.datetime.fromtimestamp(mute_until, CST).strftime("%m-%d %H:%M")
        return {"inline_keyboard": [[{"text": f"🔔 已静音至 {until_str} · 点击取消", "callback_data": f"unm:{token}"}]]}
    return {"inline_keyboard": [[{"text": "🔕 静音 1 天", "callback_data": f"m1d:{token}"}]]}


def _answer_tg_callback(callback_id: str, text: str, acfg: dict, show_alert: bool = False) -> None:
    if not callback_id:
        return
    try:
        _telegram_api(
            "answerCallbackQuery",
            {"callback_query_id": callback_id, "text": text, "show_alert": show_alert},
            acfg,
            timeout=10,
        )
    except Exception as exc:
        print(f"[tg-poller] answerCallbackQuery error: {exc}", flush=True)


def _edit_tg_reply_markup(chat_id: str, message_id: int | None, reply_markup: dict, acfg: dict) -> None:
    if not chat_id or not message_id:
        return
    try:
        _telegram_api(
            "editMessageReplyMarkup",
            {"chat_id": chat_id, "message_id": int(message_id), "reply_markup": reply_markup},
            acfg,
            timeout=10,
        )
    except urllib.error.HTTPError as exc:
        # Ignore benign 400 errors when markup is already identical or message is too old/deleted.
        if exc.code != 400:
            print(f"[tg-poller] editMessageReplyMarkup HTTP {exc.code}", flush=True)
    except Exception as exc:
        print(f"[tg-poller] editMessageReplyMarkup error: {exc}", flush=True)


def _resolve_telegram_creds(acfg: dict) -> tuple[str, list, str]:
    token = str(acfg.get("telegram_bot_token", "")).strip()
    chat_ids = [str(x).strip() for x in (acfg.get("telegram_chat_ids") or []) if str(x).strip()]
    api_base = str(acfg.get("telegram_api_base") or "https://api.telegram.org").strip().rstrip("/")
    if not (api_base.startswith("https://") or api_base.startswith("http://")):
        api_base = "https://api.telegram.org"
    return token, chat_ids, api_base


def _send_telegram(html_msg: str, acfg: dict, reply_markup: dict | None = None) -> tuple[bool, str]:
    token, chat_ids, _ = _resolve_telegram_creds(acfg)
    if not token or not chat_ids:
        return False, "Telegram Bot Token 或 Chat IDs 未配置"

    for cid in chat_ids:
        payload: dict = {
            "chat_id": cid,
            "text": html_msg,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        if reply_markup:
            payload["reply_markup"] = reply_markup
        body = _telegram_api("sendMessage", payload, acfg, timeout=12)
        if not body.get("ok"):
            return False, f"chat {cid}: {body}"
    return True, "ok"


def _send_telegram_document(filename: str, content: bytes, caption: str, acfg: dict) -> tuple[bool, str]:
    token, chat_ids, api_base = _resolve_telegram_creds(acfg)
    if not token or not chat_ids:
        return False, "Telegram 未配置"
    boundary = "----LinkMonitorBoundary" + secrets.token_hex(8)
    url = f"{api_base}/bot{token}/sendDocument"
    for cid in chat_ids:
        parts = [
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{cid}\r\n".encode(),
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n{caption}\r\n".encode(),
            (
                f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"{filename}\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n"
            ).encode() + content + b"\r\n",
            f"--{boundary}--\r\n".encode(),
        ]
        body_bytes = b"".join(parts)
        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            res = json.loads(resp.read().decode("utf-8"))
            if not res.get("ok"):
                return False, f"chat {cid}: {res}"
    return True, "ok"


def _send_wecom(plain_msg: str, acfg: dict) -> tuple[bool, str]:
    corp_id = str(acfg.get("wecom_corp_id", "")).strip()
    secret = str(acfg.get("wecom_secret", "")).strip()
    try:
        agent_id = int(acfg.get("wecom_agent_id") or 0)
    except (ValueError, TypeError):
        agent_id = 0
    if not corp_id or not secret or agent_id <= 0:
        return False, "企业微信 CorpID / AgentID / Secret 未配置完整"

    base = str(acfg.get("wecom_proxy_base") or "https://qyapi.weixin.qq.com").strip().rstrip("/")
    if not (base.startswith("https://") or base.startswith("http://")):
        base = "https://qyapi.weixin.qq.com"
    to_user = str(acfg.get("wecom_to_user") or "@all").strip() or "@all"
    sec_fp = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:10]
    cache_key = f"{base}|{corp_id}|{agent_id}|{sec_fp}"
    now = time.time()
    access_token = ""
    with WECOM_TOKEN_LOCK:
        cached = WECOM_TOKEN_CACHE.get(cache_key)
        if cached and cached[1] > now + 60:
            access_token = cached[0]

    if not access_token:
        qs = urllib.parse.urlencode({"corpid": corp_id, "corpsecret": secret})
        with urllib.request.urlopen(f"{base}/cgi-bin/gettoken?{qs}", timeout=12) as resp:
            tj = json.loads(resp.read().decode("utf-8"))
        if tj.get("errcode") != 0 or not tj.get("access_token"):
            return False, f"gettoken failed: {tj}"
        access_token = tj["access_token"]
        expires = int(tj.get("expires_in", 7200))
        with WECOM_TOKEN_LOCK:
            WECOM_TOKEN_CACHE[cache_key] = (access_token, now + expires)

    send_url = f"{base}/cgi-bin/message/send?access_token={urllib.parse.quote(access_token)}"
    payload = json.dumps({
        "touser": to_user,
        "msgtype": "text",
        "agentid": agent_id,
        "text": {"content": plain_msg},
    }, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(send_url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=12) as resp:
        rj = json.loads(resp.read().decode("utf-8"))
    if rj.get("errcode") != 0:
        return False, f"send failed: {rj}"
    return True, "ok"


def _fmt_duration(sec: int) -> str:
    sec = max(0, int(sec))
    if sec < 60:
        return f"{sec} 秒"
    mins, s = divmod(sec, 60)
    if mins < 60:
        return f"{mins} 分 {s} 秒"
    hrs, m = divmod(mins, 60)
    return f"{hrs} 小时 {m} 分 {s} 秒"


def format_alert_messages(title: str, fields: list[tuple[str, str, str, bool]], dash_url: str = "") -> tuple[str, str, str]:
    """Return (plain_for_wecom, html_for_telegram, compact_event_detail)."""
    plain_lines = [title, ""]
    html_lines = [f"<b>{html.escape(title)}</b>", ""]
    compact_parts = []
    for icon, label, val, is_code in fields:
        plain_lines.append(f"{icon} {label}：{val}")
        esc_val = html.escape(val)
        v_html = f"<code>{esc_val}</code>" if is_code else esc_val
        html_lines.append(f"{icon} <b>{html.escape(label)}：</b>{v_html}")
        compact_parts.append(f"{label}: {val}")
    if dash_url:
        plain_lines.append(f"🌐 看板：{dash_url}")
        esc_u = html.escape(dash_url, quote=True)
        html_lines.append(f'🌐 <b>看板：</b><a href="{esc_u}">{esc_u}</a>')
    return "\n".join(plain_lines), "\n".join(html_lines), " | ".join(compact_parts)


def dispatch_alert(
    title: str,
    fields: list[tuple[str, str, str, bool]],
    force: bool = False,
    channel: str = "all",
    dash_url: str = "",
    alert_key: str = "",
) -> dict:
    cfg = get_config()
    acfg = cfg.get("alert", {})
    if not force and not acfg.get("enabled", True):
        return {"skipped": True}

    if not dash_url and cfg.get("domain"):
        dom = str(cfg["domain"]).strip()
        dash_url = dom if dom.startswith(("http://", "https://")) else f"https://{dom}"

    plain, html_msg, _ = format_alert_messages(title, fields, dash_url)
    results = {}

    want_wecom = (channel == "wecom") or (channel == "all" and (acfg.get("wecom", False) or (force and acfg.get("wecom", False))))
    want_tg = (channel == "telegram") or (channel == "all" and (acfg.get("telegram", False) or (force and acfg.get("telegram", False))))
    if channel == "all" and force:
        want_wecom = bool(acfg.get("wecom", False))
        want_tg = bool(acfg.get("telegram", False))

    if want_wecom:
        try:
            ok, msg = _send_wecom(plain, acfg)
            results["wecom"] = {"ok": ok, "msg": msg}
            if not ok:
                print(f"[alert] wecom: {msg}", flush=True)
        except Exception as exc:
            results["wecom"] = {"ok": False, "msg": str(exc)}
            print(f"[alert] wecom exception: {exc}", flush=True)

    if want_tg:
        try:
            reply_markup = _tg_mute_keyboard(_register_tg_callback_key(alert_key)) if alert_key else None
            ok, msg = _send_telegram(html_msg, acfg, reply_markup=reply_markup)
            results["telegram"] = {"ok": ok, "msg": msg}
            if not ok:
                print(f"[alert] telegram: {msg}", flush=True)
        except Exception as exc:
            results["telegram"] = {"ok": False, "msg": str(exc)}
            print(f"[alert] telegram exception: {exc}", flush=True)

    return results


def evaluate_alerts_async() -> None:
    threading.Thread(target=_evaluate_alerts, daemon=True).start()


def _evaluate_alerts() -> None:
    if not ALERT_LOCK.acquire(blocking=False):
        return
    try:
        cfg = get_config()
        policy = get_alert_policy(cfg)
        if not policy["enabled"]:
            return
        fail_streak_req = policy["fail_streak"]
        recover_streak_req = policy["recover_streak"]
        cooldown = policy["cooldown_seconds"]
        min_rc = policy["root_cause_min_links"]
        node_offline_sec = policy["node_offline_seconds"]
        domain = str(cfg.get("domain", "")).strip()
        dash_url = (domain if domain.startswith(("http://", "https://")) else f"https://{domain}") if domain else ""

        payload = compute_topology_payload("30m", is_admin=True, use_cache=False)
        nodes = payload["nodes"]
        hb_map = payload.get("heartbeats") or {}
        chain_names = {c["id"]: c["name"] for c in payload.get("chains", [])}
        all_real = [l for l in payload["links"] if not l.get("isMirror")]
        alert_real = [l for l in all_real if _link_alert_enabled(l, nodes)]
        real_links = [l for l in alert_real if l["status"] in ("ok", "warning", "error")]
        now = int(time.time())
        ts_str = dt.datetime.fromtimestamp(now, CST).strftime("%Y-%m-%d %H:%M:%S (UTC+8)")

        err_by_dst: dict[str, list[dict]] = {}
        links_by_dst: dict[str, list[dict]] = {}
        runner_links: dict[str, list[dict]] = {}
        for l in real_links:
            links_by_dst.setdefault(l["dst"], []).append(l)
            if l["status"] == "error":
                err_by_dst.setdefault(l["dst"], []).append(l)
        for l in alert_real:
            runner = l.get("probeNode") or l["src"]
            if runner in nodes and nodes[runner].get("kind") != "target":
                runner_links.setdefault(runner, []).append(l)

        converged_dsts = {dst for dst, arr in err_by_dst.items() if len(arr) >= min_rc}

        candidates: dict[str, dict] = {}
        if node_offline_sec > 0:
            for runner, r_links in runner_links.items():
                last_push = max(
                    int(hb_map.get(runner, {}).get("lastPushTs") or 0),
                    max((int(x.get("lastTs") or 0) for x in r_links), default=0),
                )
                if last_push <= 0:
                    continue
                runner_name = node_label(nodes, runner)
                offline_age = now - last_push
                if offline_age >= node_offline_sec:
                    last_push_str = dt.datetime.fromtimestamp(last_push, CST).strftime("%m/%d %H:%M:%S")
                    candidates[f"probe:{runner}"] = {
                        "level": "error",
                        "sample_ts": max(last_push, now - (now % 30)),
                        "req_fail": 1,
                        "req_recover": min(2, recover_streak_req),
                        "title": "🔌 探针节点失联告警",
                        "fields": [
                            ("🖥️", "失联节点", runner_name, False),
                            ("⏱️", "已失联时长", _fmt_duration(offline_age), True),
                            ("📡", "最后上报", last_push_str, True),
                            ("🕒", "触发时间", ts_str, True),
                        ],
                        "recover_title": "✅ 探针节点已恢复上报",
                        "recover_fields": [
                            ("🖥️", "恢复节点", runner_name, False),
                            ("📡", "当前状态", "探针心跳与样本上报已恢复", False),
                            ("🕒", "恢复时间", ts_str, True),
                        ],
                    }
                else:
                    candidates[f"probe:{runner}"] = {
                        "level": "ok",
                        "sample_ts": last_push,
                        "req_fail": 1,
                        "req_recover": min(2, recover_streak_req),
                        "recover_title": "✅ 探针节点已恢复上报",
                        "recover_fields": [
                            ("🖥️", "恢复节点", runner_name, False),
                            ("📡", "当前状态", "探针心跳与样本上报已恢复", False),
                            ("🕒", "恢复时间", ts_str, True),
                        ],
                    }
        dst_policies: dict[str, list[tuple[str, int]]] = {}
        for link in all_real:
            policies = dst_policies.setdefault(link["dst"], [])
            if link.get("alertPolicyRev"):
                policies.append((link["alertPolicyRev"], link.get("alertPolicySince", 0)))
        for dst, policies in dst_policies.items():
            dst_name = node_label(nodes, dst)
            revision = ",".join(sorted(rev for rev, _ in policies))
            policy_since = max((since for _, since in policies), default=0)
            dst_sample_ts = max((int(x.get("lastTs") or 0) for x in links_by_dst.get(dst, [])), default=0)
            if dst in converged_dsts:
                items = err_by_dst[dst]
                srcs = " / ".join(sorted({node_label(nodes, x["src"]) for x in items}))
                fields = [
                    ("🎯", "疑似故障节点", dst_name, False),
                    ("🔗", "受影响链路", f"{len(items)} 条（{srcs} → {dst_name}）", False),
                    ("🧩", "收敛说明", "多条上游同时探测异常，已收敛为单条根因通知", False),
                    ("🕒", "触发时间", ts_str, True),
                ]
                rec_fields = [
                    ("🎯", "恢复节点", dst_name, False),
                    ("📡", "当前状态", "多条上游探测已恢复正常", False),
                    ("🕒", "恢复时间", ts_str, True),
                ]
                candidates[f"dst:{dst}"] = {
                    "level": "error",
                    "policy_revision": revision,
                    "policy_since": policy_since,
                    "sample_ts": dst_sample_ts,
                    "title": f"🔥 节点故障收敛告警",
                    "fields": fields,
                    "recover_title": f"✅ 节点已恢复连通",
                    "recover_fields": rec_fields,
                }
            else:
                rec_fields = [
                    ("🎯", "恢复节点", dst_name, False),
                    ("📡", "当前状态", "上游链路探测已恢复正常", False),
                    ("🕒", "恢复时间", ts_str, True),
                ]
                candidates[f"dst:{dst}"] = {
                    "level": "ok",
                    "policy_revision": revision,
                    "policy_since": policy_since,
                    "sample_ts": dst_sample_ts,
                    "recover_title": f"✅ 节点已恢复连通",
                    "recover_fields": rec_fields,
                }

        lat_lbl = LATENCY_MODE_LABELS.get(policy["latency_mode"], "延迟判定")
        for l in real_links:
            key = f"link:{_link_probe_key(l)}"
            src_name = node_label(nodes, l["src"])
            dst_name = node_label(nodes, l["dst"])
            ch_label = chain_names.get(l.get("chain", ""), l.get("chain", ""))
            eff_level = "suppressed" if (l["status"] == "error" and l["dst"] in converged_dsts) else l["status"]
            rtt_s = "超时" if l["current"] is None else f"{l['current']} ms"
            if l.get("evalRtt") is not None and policy["latency_mode"] != "avg_90s":
                if policy["latency_mode"] == "ratio_5m" and l.get("exceedPct") is not None:
                    lat_detail = f"{rtt_s} · {lat_lbl} {l['exceedPct']:.0f}% (中位 {l['evalRtt']} ms)"
                else:
                    lat_detail = f"{rtt_s} · {lat_lbl} {l['evalRtt']} ms"
            else:
                lat_detail = rtt_s
            port_disp = "ICMP" if l.get("port") == "ICMP" else f":{l['port']}"
            probe_disp = f"{l['method']} ({port_disp})"
            is_err = l["status"] == "error"
            loss_summary = f"TCP 失败 {l['recentFail']:.2f}% · {_recent_icmp_summary(l, 2)}"
            consecutive_only = l.get("alertMode") == "consecutive"
            if consecutive_only:
                latency_summary = rtt_s
            elif l.get("alertMode") == "adaptive" and l.get("adaptiveWarnMs") is not None:
                latency_summary = (
                    f"{lat_detail}（自适应基线 {l.get('baselineMs', '-')}ms"
                    f" · 告警 ≥{l['adaptiveWarnMs']}ms · 异常 ≥{l['adaptiveErrMs']}ms）"
                )
            else:
                latency_summary = f"{lat_detail}（告警 ≥{l['warnMs']}ms · 异常 ≥{l['errMs']}ms）"
            fields = [
                ("🔗", "异常链路" if is_err else "告警链路", f"{src_name} → {dst_name}", False),
                ("📂", "所属分组", ch_label, False),
                ("📡", "探测方式", probe_disp, True),
                ("⏱️", "当前延迟", latency_summary, False),
            ]
            if consecutive_only:
                required = l.get("alertConsecutiveFailures", DEFAULT_LINK_OUTAGE_FAILURES)
                fields.append(("🎯", "异常判定", f"连续失败 {l['consecFail']} 次，阈值 {required} 次", True))
            fields.extend([
                ("📉", "近 5 分钟", loss_summary, True),
                ("🕒", "触发时间", ts_str, True),
            ])
            rec_fields = [
                ("🔗", "恢复链路", f"{src_name} → {dst_name}", False),
                ("📂", "所属分组", ch_label, False),
                ("⏱️", "当前延迟", rtt_s, True),
                ("📉", "近 5 分钟", loss_summary, True),
                ("🕒", "恢复时间", ts_str, True),
            ]
            candidates[key] = {
                "level": eff_level,
                "policy_revision": l.get("alertPolicyRev", ""),
                "policy_since": l.get("alertPolicySince", 0),
                "sample_ts": int(l.get("lastTs") or 0),
                "title": "🚨 链路异常告警" if is_err else "⚠️ 链路延迟告警",
                "fields": fields,
                "recover_title": "✅ 链路已恢复正常",
                "recover_fields": rec_fields,
            }

        notifications: list[tuple[str, list[tuple[str, str, str, bool]], str, str, int]] = []
        with DB_LOCK:
            conn = db_connect()
            try:
                for key, info in candidates.items():
                    lvl = info["level"]
                    if lvl == "suppressed":
                        continue
                    sample_ts = int(info.get("sample_ts") or 0)
                    revision = info.get("policy_revision", "")
                    row = conn.execute(
                        "SELECT status, bad_streak, ok_streak, last_alert_ts, last_level, alert_started_ts, last_sample_ts, mute_until, policy_revision FROM alert_state WHERE key = ?",
                        (key,),
                    ).fetchone()
                    status, bad_s, ok_s, last_ts, last_lvl, started_ts, prev_sample_ts, mute_until = (
                        row[:-1] if row and row[-1] == revision else ("ok", 0, 0, 0, "ok", 0, info.get("policy_since", 0), 0)
                    )
                    if sample_ts <= prev_sample_ts:
                        continue

                    if lvl in ("warning", "error"):
                        bad_s += 1
                        ok_s = 0
                        req_fail = int(info.get("req_fail", fail_streak_req))
                        should_notify = False
                        if mute_until and mute_until <= now:
                            mute_until = 0
                        is_muted = mute_until > now
                        if status == "ok" and bad_s >= req_fail:
                            status = "alerting"
                            started_ts = now
                            mute_until = 0
                            should_notify = True
                        elif status == "alerting":
                            if not started_ts:
                                started_ts = last_ts or now
                            if not is_muted:
                                if lvl == "error" and last_lvl == "warning":
                                    should_notify = True
                                elif (now - last_ts) >= cooldown:
                                    should_notify = True
                        if should_notify:
                            last_ts = now
                            last_lvl = lvl
                            notifications.append((info["title"], info["fields"], lvl, key, 0))
                    else:
                        bad_s = 0
                        if status == "alerting":
                            ok_s += 1
                            req_recover = int(info.get("req_recover", recover_streak_req))
                            if ok_s >= req_recover:
                                dur = max(0, now - started_ts) if started_ts else 0
                                status = "ok"
                                ok_s = 0
                                last_lvl = "ok"
                                started_ts = 0
                                mute_until = 0
                                rec_fields = list(info["recover_fields"])
                                if dur > 0:
                                    rec_fields.insert(-1, ("⏳", "故障持续", _fmt_duration(dur), True))
                                notifications.append((info["recover_title"], rec_fields, "recover", key, dur))

                    conn.execute(
                        """
                        INSERT INTO alert_state(key, status, bad_streak, ok_streak, last_alert_ts, last_level, alert_started_ts, last_sample_ts, mute_until, policy_revision)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET
                            status=excluded.status,
                            bad_streak=excluded.bad_streak,
                            ok_streak=excluded.ok_streak,
                            last_alert_ts=excluded.last_alert_ts,
                            last_level=excluded.last_level,
                            alert_started_ts=excluded.alert_started_ts,
                            last_sample_ts=excluded.last_sample_ts,
                            mute_until=excluded.mute_until,
                            policy_revision=excluded.policy_revision
                        """,
                        (key, status, bad_s, ok_s, last_ts, last_lvl, started_ts, sample_ts, mute_until, revision),
                    )
                conn.commit()
            finally:
                conn.close()

        for title, fields, ev_lvl, ev_key, dur in notifications:
            _, _, compact = format_alert_messages(title, fields, dash_url)
            log_alert_event(ev_lvl, ev_key, title, compact, dur)
            dispatch_alert(
                title,
                fields,
                dash_url=dash_url,
                alert_key=(ev_key if ev_lvl in ("warning", "error") else ""),
            )
    finally:
        ALERT_LOCK.release()


def _handle_telegram_callback(cq: dict, acfg: dict | None = None, now: int | None = None) -> dict:
    """Process a Telegram inline button callback (mute 1 day / unmute) for an active alert."""
    if acfg is None:
        acfg = get_config().get("alert", {})
    callback_id = str(cq.get("id") or "")
    data = str(cq.get("data") or "").strip()
    msg = cq.get("message") or {}
    chat_id = str((msg.get("chat") or {}).get("id") or "").strip()
    message_id = msg.get("message_id")
    _, allowed_chats, _ = _resolve_telegram_creds(acfg)

    if not chat_id or chat_id not in allowed_chats:
        _answer_tg_callback(callback_id, "⛔ 未授权操作", acfg, show_alert=True)
        return {"ok": False, "reason": "unauthorized"}

    m = TG_CALLBACK_RE.match(data)
    if not m:
        _answer_tg_callback(callback_id, "⚠️ 无效操作", acfg)
        return {"ok": False, "reason": "invalid_data"}

    action, token = m.group(1), m.group(2)
    alert_key = _resolve_tg_callback_key(token)
    if not alert_key:
        _answer_tg_callback(callback_id, "✅ 该告警记录已恢复或已清理", acfg)
        _edit_tg_reply_markup(chat_id, message_id, {"inline_keyboard": []}, acfg)
        return {"ok": False, "reason": "unknown_key"}

    ts = int(time.time()) if now is None else int(now)
    cb_answer: tuple[str, bool] | None = None
    markup_update: dict | None = None
    event_to_log: tuple[str, str, str, str] | None = None
    result: dict
    with ALERT_LOCK:
        with DB_LOCK:
            conn = db_connect()
            try:
                row = conn.execute("SELECT status, mute_until FROM alert_state WHERE key = ?", (alert_key,)).fetchone()
                if not row or row[0] != "alerting":
                    cb_answer = ("✅ 该告警已恢复，无需静音" if action == "m1d" else "✅ 该告警已恢复", False)
                    markup_update = {"inline_keyboard": []}
                    result = {"ok": True, "action": "already_recovered", "alert_key": alert_key}
                elif action == "m1d":
                    mute_until = ts + ALERT_MUTE_SECONDS
                    conn.execute("UPDATE alert_state SET mute_until = ? WHERE key = ?", (mute_until, alert_key))
                    conn.commit()
                    until_str = dt.datetime.fromtimestamp(mute_until, CST).strftime("%m-%d %H:%M")
                    cb_answer = (f"🔕 已静音 1 天（至 {until_str}），恢复后自动解除", False)
                    markup_update = _tg_mute_keyboard(token, mute_until)
                    event_to_log = ("info", alert_key, "🔕 Telegram 静音告警 1 天", f"对象: {alert_key} | 静音至: {until_str} (UTC+8)")
                    result = {"ok": True, "action": "muted", "alert_key": alert_key, "mute_until": mute_until}
                else:
                    conn.execute("UPDATE alert_state SET mute_until = 0 WHERE key = ?", (alert_key,))
                    conn.commit()
                    cb_answer = ("🔔 已取消静音，将按策略继续告警", False)
                    markup_update = _tg_mute_keyboard(token, 0)
                    event_to_log = ("info", alert_key, "🔔 Telegram 取消告警静音", f"对象: {alert_key}")
                    result = {"ok": True, "action": "unmuted", "alert_key": alert_key}
            finally:
                conn.close()

    if cb_answer is not None:
        _answer_tg_callback(callback_id, cb_answer[0], acfg, show_alert=cb_answer[1])
    if markup_update is not None:
        _edit_tg_reply_markup(chat_id, message_id, markup_update, acfg)
    if event_to_log is not None:
        log_alert_event(*event_to_log)
    return result


# ---- Manual & Scheduled Hot Backup Engine ----
BACKUP_NAME_RE = re.compile(r"^link-monitor-[a-z]+-\d{8}-\d{6}\.tar\.gz$")


def list_backups() -> list[dict]:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    items = []
    for p in sorted(BACKUP_DIR.glob("link-monitor-*.tar.gz"), reverse=True):
        if not BACKUP_NAME_RE.match(p.name):
            continue
        st = p.stat()
        parts = p.name.split("-")
        reason = parts[2] if len(parts) >= 4 else "manual"
        items.append({
            "name": p.name,
            "reason": reason,
            "size": st.st_size,
            "ts": int(st.st_mtime),
            "ts_cst": dt.datetime.fromtimestamp(st.st_mtime, CST).strftime("%Y-%m-%d %H:%M:%S"),
        })
    return items


def create_backup(reason: str = "manual", include_db: bool = True, telegram_push: bool = False) -> dict:
    reason_clean = re.sub(r"[^a-z]", "", reason.lower()) or "manual"
    cfg = get_config()
    bcfg = cfg.get("backup", {})
    retention = max(1, min(100, int(bcfg.get("retention_count", 14))))

    with BACKUP_LOCK:
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        now_dt = dt.datetime.now(CST)
        stamp = now_dt.strftime("%Y%m%d-%H%M%S")
        archive_name = f"link-monitor-{reason_clean}-{stamp}.tar.gz"
        archive_path = BACKUP_DIR / archive_name

        topo_bytes = json.dumps(get_topology_snapshot(), ensure_ascii=False, indent=2).encode("utf-8")

        with tempfile.TemporaryDirectory(prefix="lm-bak-") as td:
            td_path = Path(td)
            (td_path / "topology.json").write_bytes(topo_bytes)
            meta = {
                "created_at": now_dt.strftime("%Y-%m-%d %H:%M:%S CST"),
                "reason": reason_clean,
                "include_db": bool(include_db),
                "domain": cfg.get("domain", ""),
            }
            (td_path / "manifest.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

            if include_db and DB_PATH.exists():
                db_dst = td_path / "metrics.db"
                with DB_LOCK:
                    src_conn = sqlite3.connect(str(DB_PATH), timeout=15)
                    dst_conn = sqlite3.connect(str(db_dst))
                    try:
                        src_conn.backup(dst_conn)
                    finally:
                        dst_conn.close()
                        src_conn.close()

            tmp_tar = archive_path.with_suffix(".gz.tmp")
            with tarfile.open(tmp_tar, "w:gz") as tf:
                for fn in ("manifest.json", "topology.json", "metrics.db"):
                    fp = td_path / fn
                    if fp.exists():
                        tf.add(fp, arcname=fn)
            os.chmod(tmp_tar, 0o600)
            os.replace(tmp_tar, archive_path)

        # Rotate old archives
        all_files = sorted(BACKUP_DIR.glob("link-monitor-*.tar.gz"), reverse=True)
        for old_f in all_files[retention:]:
            try:
                old_f.unlink()
            except Exception:
                pass

        tg_status = None
        if telegram_push:
            try:
                cap = (
                    f"📦 拓扑配置备份完成\n\n"
                    f"🏷️ 类型：{'自动定时' if reason_clean == 'auto' else '手动备份'}\n"
                    f"🗂️ 文件：topology-{stamp}.json\n"
                    f"🛡️ 说明：仅含拓扑配置（零密钥），可直接导入恢复\n"
                    f"🕒 时间：{now_dt.strftime('%Y-%m-%d %H:%M:%S (UTC+8)')}"
                )
                ok, msg = _send_telegram_document(f"topology-{stamp}.json", topo_bytes, cap, cfg.get("alert", {}))
                tg_status = {"ok": ok, "msg": msg}
            except Exception as exc:
                tg_status = {"ok": False, "msg": str(exc)}

        st = archive_path.stat()
        log_alert_event("info", "backup", f"📦 已创建备份 ({'自动' if reason_clean=='auto' else '手动'})", f"{archive_name} ({round(st.st_size/1024, 1)} KB)", 0)
        return {
            "name": archive_name,
            "reason": reason_clean,
            "size": st.st_size,
            "ts": int(st.st_mtime),
            "ts_cst": now_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "telegram": tg_status,
        }


def restore_backup(name: str, restore_db: bool = False) -> dict:
    if not BACKUP_NAME_RE.match(name):
        raise ValueError("无效的备份文件名")
    archive_path = BACKUP_DIR / name
    if not archive_path.exists():
        raise FileNotFoundError("备份文件不存在")

    with BACKUP_LOCK:
        with tempfile.TemporaryDirectory(prefix="lm-rst-") as td:
            td_path = Path(td)
            with tarfile.open(archive_path, "r:gz") as tf:
                for member in tf.getmembers():
                    if member.name in ("topology.json", "metrics.db") and member.isfile():
                        data = tf.extractfile(member)
                        if data:
                            (td_path / member.name).write_bytes(data.read())

            topo_file = td_path / "topology.json"
            if not topo_file.exists():
                raise ValueError("备份包缺少 topology.json")
            loaded = json.loads(topo_file.read_text(encoding="utf-8"))
            with TOPO_LOCK:
                TOPOLOGY_STATE.clear()
                TOPOLOGY_STATE.update(_normalize_topology(loaded))
                _save_topology_unlocked()

            db_restored = False
            db_file = td_path / "metrics.db"
            if restore_db and db_file.exists():
                with DB_LOCK:
                    src_conn = sqlite3.connect(str(db_file))
                    dst_conn = sqlite3.connect(str(DB_PATH), timeout=15)
                    try:
                        src_conn.backup(dst_conn)
                        db_restored = True
                    finally:
                        dst_conn.close()
                        src_conn.close()

    log_alert_event("info", "backup", "♻️ 已从备份恢复配置", f"快照：{name}（{'含历史库' if db_restored else '仅拓扑配置'}）", 0)
    return {"ok": True, "db_restored": db_restored}


def delete_backup(name: str) -> None:
    if not BACKUP_NAME_RE.match(name):
        raise ValueError("无效的备份文件名")
    p = BACKUP_DIR / name
    if not p.exists():
        raise FileNotFoundError("备份文件不存在")
    p.unlink()


def backup_loop() -> None:
    while True:
        time.sleep(600)
        try:
            cfg = get_config()
            bcfg = cfg.get("backup", {})
            if not bcfg.get("enabled", True):
                continue
            interval_sec = max(3600, int(bcfg.get("interval_hours", 24)) * 3600)
            existing = list_backups()
            last_auto = next((b["ts"] for b in existing if b["reason"] == "auto"), 0)
            if (int(time.time()) - last_auto) >= interval_sec:
                create_backup(
                    reason="auto",
                    include_db=bool(bcfg.get("include_db", True)),
                    telegram_push=bool(bcfg.get("telegram_push", False)),
                )
        except Exception as exc:
            print(f"[backup] auto backup error: {exc}", flush=True)


def build_install_script(kind: str, node: str, port: int, base_url: str, exp: str, sig: str, cfg: dict) -> str:
    push_token = cfg.get("push_token", "")
    qs = urllib.parse.urlencode({"node": node, "kind": kind, "port": str(port), "exp": exp, "sig": sig})
    header = """#!/bin/sh
set -eu
step='准备执行'
trap 'status=$?; if [ "$status" -ne 0 ]; then echo "[link-monitor] ${step}失败（退出码 ${status}）。请查看上方错误。" >&2; fi' 0
"""

    if kind == "uninstall":
        return header + """echo "[link-monitor] 正在卸载云同步探针…"
step='停止探针并清理定时任务'
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now link-probe.timer 2>/dev/null || true
  systemctl stop link-probe.service 2>/dev/null || true
  rm -f /etc/systemd/system/link-probe.service /etc/systemd/system/link-probe.timer
  systemctl daemon-reload 2>/dev/null || true
fi
if command -v crontab >/dev/null 2>&1; then
  (crontab -l 2>/dev/null | grep -v 'link-probe' || true) | crontab - 2>/dev/null || true
fi
step='移除探针文件、配置和缓存'
rm -rf /var/cache/link-probe /etc/sysctl.d/99-link-probe.conf
rm -f /usr/local/sbin/link-probe.py /usr/local/sbin/link-probe.sh /usr/local/sbin/link-probe-run.sh /etc/link-probe.json /etc/link-probe.env /var/cache/link-probe-targets.json /var/cache/link-probe-targets.tsv /var/cache/link-probe-interval /var/cache/link-probe-last-slot
echo "[link-monitor] 探针卸载完成。"
"""

    if kind == "echo":
        return header + f"""echo "[link-monitor] 正在安装 1 字节 TCP Echo 应答服务，端口 {port}…"
step='下载 Echo 服务端脚本'
mkdir -p /usr/local/sbin
curl -fsSL "{base_url}/api/probe-agent?type=echo&{qs}" -o /usr/local/sbin/link-echo.py
chmod 755 /usr/local/sbin/link-echo.py
step='启动 Echo 应答服务'
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/link-echo.service <<'UNIT'
[Unit]
Description=Link Monitor 1 字节 TCP Echo 应答服务
After=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/sbin/link-echo.py {port}
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
MemoryMax=32M

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable --now link-echo.service
  systemctl is-active --quiet link-echo.service
else
  nohup python3 /usr/local/sbin/link-echo.py {port} >/dev/null 2>&1 &
fi
echo "[link-monitor] Echo 服务端安装完成，监听端口 {port}。"
"""

    # Default: kind == "probe"
    block_private = "1" if cfg.get("block_private_probe_targets", False) else "0"
    return header + f"""NODE_ID="{node}"
SERVER_URL="{base_url}"
PUSH_TOKEN="{push_token}"
BLOCK_PRIVATE="{block_private}"

echo "[link-monitor] 正在为节点 $NODE_ID 安装云同步探针…"
step='下载探针脚本'
mkdir -p /usr/local/sbin /var/cache/link-probe
install_probe_script() {{
  target="$2"
  staged=$(mktemp "${{target}}.XXXXXX")
  if curl -fsSL "${{SERVER_URL}}/api/probe-agent?type=$1&{qs}" -o "$staged" && chmod 755 "$staged"; then
    mv -f "$staged" "$target"
  else
    rm -f "$staged"
    return 1
  fi
}}
RUNNER=/usr/local/sbin/link-probe-run.sh
install_probe_script runner "$RUNNER"

if command -v python3 >/dev/null 2>&1; then
  AGENT_TYPE="Python"
  AGENT_PATH="/usr/local/sbin/link-probe.py"
  install_probe_script py "$AGENT_PATH"
  step='写入探针配置'
  CONFIG_STAGE=$(mktemp /etc/link-probe.json.XXXXXX)
  cat > "$CONFIG_STAGE" <<EOF
{{
  "node_id": "${{NODE_ID}}",
  "server_url": "${{SERVER_URL}}",
  "push_url": "${{SERVER_URL}}/api/push",
  "push_token": "${{PUSH_TOKEN}}",
  "block_private": ${{BLOCK_PRIVATE}},
  "targets": []
}}
EOF
  chmod 600 "$CONFIG_STAGE"
  mv -f "$CONFIG_STAGE" /etc/link-probe.json
  CFG_FILE="/etc/link-probe.json"
  RUN_CMD="/usr/bin/env python3 ${{AGENT_PATH}} /etc/link-probe.json"
else
  AGENT_TYPE="Shell"
  AGENT_PATH="/usr/local/sbin/link-probe.sh"
  install_probe_script sh "$AGENT_PATH"
  step='写入探针配置'
  CONFIG_STAGE=$(mktemp /etc/link-probe.env.XXXXXX)
  cat > "$CONFIG_STAGE" <<EOF
NODE_ID="${{NODE_ID}}"
SERVER_URL="${{SERVER_URL}}"
PUSH_TOKEN="${{PUSH_TOKEN}}"
EOF
  chmod 600 "$CONFIG_STAGE"
  mv -f "$CONFIG_STAGE" /etc/link-probe.env
  CFG_FILE="/etc/link-probe.env"
  RUN_CMD="/bin/sh ${{AGENT_PATH}}"
fi

step='配置定时任务'
echo "[link-monitor] 正在配置探针定时任务…"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  PROBE_USER="root"
  PROBE_GROUP="root"
  if ! id -u link-probe >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      useradd -r -s /usr/sbin/nologin -M link-probe 2>/dev/null || true
    elif command -v adduser >/dev/null 2>&1; then
      adduser -S -D -H -s /sbin/nologin link-probe 2>/dev/null || true
    fi
  fi
  if id -u link-probe >/dev/null 2>&1; then
    PROBE_USER="link-probe"
    PROBE_GROUP="$(id -gn link-probe)"
    PROBE_GID="$(id -g link-probe)"
    chown "root:$PROBE_GROUP" "$CFG_FILE"
    chmod 640 "$CFG_FILE"
    chown -R "$PROBE_USER:$PROBE_GROUP" /var/cache/link-probe
    if [ -r /proc/sys/net/ipv4/ping_group_range ] && command -v sysctl >/dev/null 2>&1; then
      read -r CUR_LO CUR_HI < /proc/sys/net/ipv4/ping_group_range 2>/dev/null || {{ CUR_LO=1; CUR_HI=0; }}
      if [ "$CUR_LO" -gt "$CUR_HI" ] 2>/dev/null; then
        PG_LO="$PROBE_GID"; PG_HI="$PROBE_GID"
      else
        PG_LO=$(( CUR_LO < PROBE_GID ? CUR_LO : PROBE_GID ))
        PG_HI=$(( CUR_HI > PROBE_GID ? CUR_HI : PROBE_GID ))
      fi
      mkdir -p /etc/sysctl.d
      printf 'net.ipv4.ping_group_range = %s %s\n' "$PG_LO" "$PG_HI" > /etc/sysctl.d/99-link-probe.conf
      sysctl -q -w "net.ipv4.ping_group_range=${{PG_LO}} ${{PG_HI}}" 2>/dev/null || true
    fi
  fi
  cat > /etc/systemd/system/link-probe.service <<UNIT
[Unit]
Description=Link Monitor 云同步探针（${{NODE_ID}}）
After=network-online.target

[Service]
Type=oneshot
User=${{PROBE_USER}}
Group=${{PROBE_GROUP}}
Environment=LINK_PROBE_CACHE_DIR=/var/cache/link-probe
Environment=LINK_PROBE_BLOCK_PRIVATE=${{BLOCK_PRIVATE}}
ExecStart=${{RUNNER}} 15 ${{RUN_CMD}}
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/cache/link-probe
MemoryMax=64M
UNIT
  cat > /etc/systemd/system/link-probe.timer <<'TIMER'
[Unit]
Description=按云端间隔运行 Link Monitor 探针

[Timer]
OnCalendar=*-*-* *:*:00/15
AccuracySec=1s
Unit=link-probe.service

[Install]
WantedBy=timers.target
TIMER
  systemctl daemon-reload
  systemctl enable link-probe.timer
  systemctl restart link-probe.timer
  SCHED="systemd 定时器（按云端设置，默认 30 秒）"
else
  (crontab -l 2>/dev/null | grep -v 'link-probe' || true; echo "* * * * * LINK_PROBE_CACHE_DIR=/var/cache/link-probe LINK_PROBE_BLOCK_PRIVATE=${{BLOCK_PRIVATE}} ${{RUNNER}} 60 ${{RUN_CMD}} >/dev/null 2>&1") | crontab -
  if command -v rc-service >/dev/null 2>&1; then
    rc-update add crond default >/dev/null 2>&1 || true
    rc-service crond start >/dev/null 2>&1 || true
  fi
  SCHED="crond（云端间隔向上取整到整分钟）"
fi

step='首次云端同步和探测'
echo "[link-monitor] 正在进行首次云端同步和探测…"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl start link-probe.service
else
  LINK_PROBE_CACHE_DIR=/var/cache/link-probe LINK_PROBE_BLOCK_PRIVATE="$BLOCK_PRIVATE" "$RUNNER" 60 $RUN_CMD
fi
echo "[link-monitor] 探针安装完成。节点 $NODE_ID，类型 $AGENT_TYPE，调度方式 $SCHED。"
"""


FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">'
    '<stop offset="0%" stop-color="#0d9488"/><stop offset="100%" stop-color="#0284c7"/>'
    '</linearGradient></defs>'
    '<rect x="1" y="1" width="30" height="30" rx="8" fill="url(#g)"/>'
    '<path d="M8.5 16C14.5 16 16 9.5 23.5 9.5M8.5 16C14.5 16 16 22.5 23.5 22.5" '
    'fill="none" stroke="#ffffff" stroke-width="2.3" stroke-linecap="round" stroke-opacity=".92"/>'
    '<circle cx="8.5" cy="16" r="3.1" fill="#ffffff"/>'
    '<circle cx="23.5" cy="9.5" r="2.7" fill="#ffffff"/>'
    '<circle cx="23.5" cy="22.5" r="2.7" fill="#ffffff"/>'
    '<circle cx="16.4" cy="12.3" r="2" fill="#fde047"/>'
    '</svg>'
)


_CONN_SEM = threading.BoundedSemaphore(48)


class ThreadedHTTPServer(ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def process_request(self, request, client_address) -> None:
        if not _CONN_SEM.acquire(timeout=1):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            _CONN_SEM.release()
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            _CONN_SEM.release()


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = 15

    def log_message(self, fmt: str, *args) -> None:
        pass

    def _accepts_gzip(self) -> bool:
        return "gzip" in (self.headers.get("Accept-Encoding") or "").lower()

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob: https: http:; connect-src 'self'; font-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'self'; form-action 'self'",
        )

    def _send_json(self, code: int, data: object, extra_headers: dict | None = None) -> None:
        raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        use_gz = len(raw) > 512 and self._accepts_gzip()
        body = gzip.compress(raw, compresslevel=5) if use_gz else raw
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        if use_gz:
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_text(
        self,
        code: int,
        text: str,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: dict | None = None,
    ) -> None:
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self._send_security_headers()
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 5242880:
                return None
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return None

    def _is_authenticated(self) -> bool:
        raw_cookie = self.headers.get("Cookie", "")
        c = http.cookies.SimpleCookie()
        try:
            c.load(raw_cookie)
        except Exception:
            return False
        morsel = c.get("lm_session")
        if not morsel:
            return False
        return verify_session_cookie(morsel.value, get_config())

    def _require_auth(self) -> bool:
        if not self._is_authenticated():
            self._send_json(401, {"ok": False, "error": "unauthorized"})
            return False
        return True

    def _check_bearer(self) -> bool:
        cfg = get_config()
        auth = self.headers.get("Authorization", "")
        tok = cfg.get("push_token", "")
        return bool(tok) and hmac.compare_digest(auth, "Bearer " + tok)

    def _public_base_url(self) -> str:
        cfg = get_config()
        domain = str(cfg.get("domain", "")).strip()
        if domain:
            return f"https://{domain}"
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "localhost"
        proto = self.headers.get("X-Forwarded-Proto") or "https"
        return f"{proto}://{host}"

    def _extract_client_ip(self):
        cidrs = get_config().get("trusted_proxy_cidrs", DEFAULT_TRUSTED_PROXY_CIDRS)
        proxies = []
        if isinstance(cidrs, (list, tuple)):
            for cidr in cidrs:
                try:
                    proxies.append(ipaddress.ip_network(str(cidr), strict=False))
                except ValueError:
                    continue

        forwarded = ",".join(self.headers.get_all("X-Forwarded-For", []))
        hops = [*forwarded.split(","), self.client_address[0]]
        # Walk from the socket peer inward and stop at the first untrusted hop.
        for hop in reversed(hops):
            try:
                address = ipaddress.ip_address(hop.strip())
            except ValueError:
                return None
            if address.version == 6 and address.ipv4_mapped:
                address = address.ipv4_mapped
            if any(address in proxy for proxy in proxies):
                continue
            return address
        return None

    def _client_ip_key(self) -> str:
        address = self._extract_client_ip()
        return str(address) if address else str(self.client_address[0])

    def _global_probe_ip(self) -> str:
        address = self._extract_client_ip()
        if address and address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        if address and address.is_global and not address.is_multicast:
            return str(address)
        return ""

    def _masked_probe_ip(self) -> str:
        ip = self._global_probe_ip()
        return _mask_host_display(ip) if ip else ""

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/healthz":
            self._send_json(200, {"ok": True, "ts": int(time.time())})
            return

        if path in ("/favicon.ico", "/favicon.svg"):
            raw = FAVICON_SVG.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)
            return

        if path in ("/", "/index.html", "/login"):
            raw, gz, etag = get_index_cached()
            if self.headers.get("If-None-Match") == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "no-cache")
                self._send_security_headers()
                self.end_headers()
                return
            use_gz = self._accepts_gzip()
            body = gz if use_gz else raw
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
            self._send_security_headers()
            if use_gz:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/api/auth/me":
            cfg = get_config()
            self._send_json(200, {
                "authenticated": self._is_authenticated(),
                "public_readonly": bool(cfg.get("public_readonly", False)),
            })
            return

        if path == "/api/topology":
            cfg = get_config()
            is_auth = self._is_authenticated()
            if not is_auth and not cfg.get("public_readonly", False):
                self._send_json(401, {"ok": False, "error": "unauthorized"})
                return
            range_key = qs.get("range", ["30m"])[0]
            if range_key not in RANGE_SECONDS:
                range_key = "30m"
            self._send_json(200, compute_topology_payload(range_key, is_admin=is_auth))
            return

        if path == "/api/admin/events":
            if not self._require_auth():
                return
            try:
                lim = int(qs.get("limit", ["100"])[0])
            except ValueError:
                lim = 100
            self._send_json(200, {"ok": True, "events": list_alert_events(lim)})
            return

        if path == "/api/admin/backups":
            if not self._require_auth():
                return
            cfg = get_config()
            bcfg = cfg.get("backup", {})
            self._send_json(200, {
                "ok": True,
                "backups": list_backups(),
                "settings": {
                    "enabled": bool(bcfg.get("enabled", True)),
                    "interval_hours": int(bcfg.get("interval_hours", 24)),
                    "retention_count": int(bcfg.get("retention_count", 14)),
                    "include_db": bool(bcfg.get("include_db", True)),
                    "telegram_push": bool(bcfg.get("telegram_push", False)),
                },
            })
            return

        if path == "/api/admin/backups/download":
            if not self._require_auth():
                return
            name = qs.get("name", [""])[0].strip()
            if not BACKUP_NAME_RE.match(name):
                self._send_json(400, {"ok": False, "error": "无效的文件名"})
                return
            fp = BACKUP_DIR / name
            if not fp.exists():
                self._send_json(404, {"ok": False, "error": "备份不存在"})
                return
            raw = fp.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)
            return

        if path == "/api/bg-image":
            cfg = get_config()
            if not self._is_authenticated() and not cfg.get("public_readonly", False):
                self._send_json(401, {"error": "unauthorized"})
                return
            mime_map = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".gif": "image/gif"}
            found = None
            for ext, mime in mime_map.items():
                p = DATA_DIR / f"custom-bg{ext}"
                if p.exists():
                    found = (p, mime)
                    break
            if not found:
                self._send_json(404, {"error": "not_found"})
                return
            raw = found[0].read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", found[1])
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(raw)
            return

        if path == "/api/admin/export":
            if not self._require_auth():
                return
            topo = get_topology_snapshot()
            self._send_json(200, topo)
            return

        # Cloud-synced probe configuration endpoint (Bearer token auth)
        if path == "/api/probe/config":
            if not self._check_bearer():
                self._send_json(401, {"error": "invalid_token"})
                return
            node_id = qs.get("node", [""])[0].strip()
            fmt = qs.get("format", ["json"])[0].strip().lower()
            if not node_id:
                self._send_json(400, {"error": "missing_node"})
                return
            ua = self.headers.get("User-Agent", "")
            client_ip = self._global_probe_ip()
            record_heartbeat(node_id, "config", ua, client_ip)
            record_probe_ip(node_id, _mask_host_display(client_ip) if client_ip else "")
            topo = get_topology_snapshot()
            targets = []
            for l in topo["links"]:
                owner_node = l.get("probeNode") or l["src"]
                if not _is_active_probe(l) or owner_node != node_id:
                    continue
                host = str(l.get("probeHost", "")).strip()
                if not host:
                    continue
                targets.append({
                    "link_id": _link_probe_key(l),
                    "host": host,
                    "port": int(l.get("probePort", 443)),
                    "mode": l.get("probeMode", "tcp"),
                    "ipv6": bool(l.get("probeIpv6", False)),
                    "icmp": bool(l.get("probeIcmp", True)),
                })
            if fmt == "tsv":
                lines = [
                    f"{t['link_id']}\t{t['host']}\t{t['port']}\t{t['mode']}\t{1 if t['ipv6'] else 0}\t{1 if t['icmp'] else 0}"
                    for t in targets
                ]
                if qs.get("schedule") == ["1"]:
                    lines.insert(0, f"#interval_seconds\t{get_probe_interval(get_config())}")
                tsv_body = "\n".join(lines) + ("\n" if lines else "")
                etag = f'"{hashlib.sha256(tsv_body.encode("utf-8")).hexdigest()[:16]}"'
                if (self.headers.get("If-None-Match") or "").strip() == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-store")
                    self._send_security_headers()
                    self.end_headers()
                    return
                self._send_text(200, tsv_body, extra_headers={"ETag": etag})
                return
            payload_obj = {
                "ok": True,
                "node": node_id,
                "push_url": f"{self._public_base_url()}/api/push",
                "interval_seconds": get_probe_interval(get_config()),
                "targets": targets,
            }
            etag = f'"{hashlib.sha256(json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:16]}"'
            if (self.headers.get("If-None-Match") or "").strip() == etag:
                self.send_response(304)
                self.send_header("ETag", etag)
                self.send_header("Cache-Control", "no-store")
                self._send_security_headers()
                self.end_headers()
                return
            self._send_json(200, payload_obj, extra_headers={"ETag": etag})
            return

        # 10-minute signed one-click installer endpoints
        if path == "/api/install.sh":
            cfg = get_config()
            node = qs.get("node", [""])[0].strip()
            kind = qs.get("kind", ["probe"])[0].strip()
            port_s = qs.get("port", ["18707"])[0].strip()
            exp_s = qs.get("exp", [""])[0].strip()
            sig = qs.get("sig", [""])[0].strip()
            try:
                port = int(port_s)
            except ValueError:
                port = 18707
            if kind not in ("probe", "uninstall", "echo") or not verify_install_params(kind, node, port, exp_s, sig, cfg):
                self._send_text(403, "# 安装或卸载链接无效或已过期，请在后台重新生成命令。\n")
                return
            script = build_install_script(kind, node, port, self._public_base_url(), exp_s, sig, cfg)
            self._send_text(200, script, "text/x-shellscript; charset=utf-8")
            return

        if path == "/api/probe-agent":
            cfg = get_config()
            agent_type = qs.get("type", ["py"])[0].strip()
            node = qs.get("node", [""])[0].strip()
            kind = qs.get("kind", ["probe"])[0].strip()
            port_s = qs.get("port", ["18707"])[0].strip()
            exp_s = qs.get("exp", [""])[0].strip()
            sig = qs.get("sig", [""])[0].strip()
            try:
                port = int(port_s)
            except ValueError:
                port = 18707
            if not verify_install_params(kind, node, port, exp_s, sig, cfg):
                self._send_text(403, "# 下载签名无效或已过期，请在后台重新生成命令。\n")
                return
            file_map = {
                "py": PROBE_DIR / "link-probe.py",
                "sh": PROBE_DIR / "link-probe.sh",
                "runner": PROBE_DIR / "link-probe-run.sh",
                "echo": PROBE_DIR / "link-echo.py",
            }
            target_file = file_map.get(agent_type)
            if not target_file or not target_file.exists():
                self._send_text(404, "# 主控上缺少所需的探针或 Echo 文件。\n")
                return
            self._send_text(200, target_file.read_text(encoding="utf-8"))
            return

        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/login":
            client_ip = self._client_ip_key()
            now_ts = int(time.time())
            with LOGIN_LOCK:
                attempts = [t for t in LOGIN_FAILURES.get(client_ip, []) if (now_ts - t) < 600]
                if attempts:
                    LOGIN_FAILURES[client_ip] = attempts
                else:
                    LOGIN_FAILURES.pop(client_ip, None)
                if len(attempts) >= 8:
                    self._send_json(429, {"ok": False, "error": "登录失败次数过多，请 10 分钟后再试"})
                    return
            cfg = get_config()
            body = self._read_json() or {}
            username = str(body.get("username", "admin")).strip()
            password = str(body.get("password", ""))
            expected_user = str(cfg.get("web_username", "admin")).strip() or "admin"
            if not hmac.compare_digest(username, expected_user) or not verify_password(password, cfg):
                with LOGIN_LOCK:
                    arr = [t for t in LOGIN_FAILURES.get(client_ip, []) if (now_ts - t) < 600]
                    arr.append(now_ts)
                    LOGIN_FAILURES[client_ip] = arr
                time.sleep(0.4)
                self._send_json(401, {"ok": False, "error": "用户名或密码错误"})
                return
            with LOGIN_LOCK:
                LOGIN_FAILURES.pop(client_ip, None)
            tok = make_session_cookie(cfg)
            cookie = f"lm_session={tok}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age={86400*30}"
            self._send_json(200, {"ok": True}, {"Set-Cookie": cookie})
            return

        if path == "/api/logout":
            cookie = "lm_session=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0"
            self._send_json(200, {"ok": True}, {"Set-Cookie": cookie})
            return

        if path == "/api/admin/ix-switch":
            if not self._require_auth():
                return
            if self.headers.get_content_type() != "application/json":
                self._send_json(415, {"error": "切换请求须使用 JSON"})
                return
            body = self._read_json()
            node_id = body.get("node") if isinstance(body, dict) else None
            target = body.get("target") if isinstance(body, dict) else None
            if not isinstance(node_id, str) or not SLUG_RE.fullmatch(node_id) or target not in ("primary", "backup"):
                self._send_json(400, {"error": "请选择有效的前置和目标线路"})
                return
            if not get_config().get("ix_control_hashes", {}).get(node_id) or node_id not in get_topology_snapshot()["nodes"]:
                self._send_json(409, {"error": "前置尚未启用后台切换"})
                return
            try:
                queue_ix_switch(node_id, target)
            except ValueError as error:
                self._send_json(409, {"error": str(error)})
                return
            self._send_json(202, {"ok": True})
            return

        if path == "/api/probe/ix-failover":
            if not self._check_bearer():
                self._send_json(401, {"error": "invalid_token"})
                return
            body = self._read_json()
            if not isinstance(body, dict):
                self._send_json(400, {"error": "invalid_failover_status"})
                return
            fields = {
                "mode": ("observe", "auto"), "active": ("primary", "backup"),
                "decision": ("hold", "both-down", "failover"),
                "primary_health": ("up", "down", "checking"), "backup_health": ("up", "down", "checking"),
            }
            node_id, primary_id, backup_id = (body.get(key) for key in ("node", "primary_link", "backup_link"))
            if (not all(isinstance(key, str) and key for key in (node_id, primary_id, backup_id)) or primary_id == backup_id
                    or any(body.get(key) not in allowed for key, allowed in fields.items())):
                self._send_json(400, {"error": "invalid_failover_status"})
                return
            control_hash = get_config().get("ix_control_hashes", {}).get(node_id, "")
            control_token = self.headers.get("X-Link-IX-Control", "")
            if control_hash and (not control_token or not hmac.compare_digest(
                hashlib.sha256(control_token.encode()).hexdigest(), control_hash
            )):
                self._send_json(403, {"error": "invalid_ix_controller"})
                return
            result = body.get("command_result") if control_hash else None
            if result is not None and (not isinstance(result, dict) or not isinstance(result.get("id"), str)
                                       or not re.fullmatch(r"[0-9a-f]{32}", result["id"])
                                       or result.get("state") not in ("applied", "unhealthy", "failed", "expired")):
                self._send_json(400, {"error": "invalid_ix_command_result"})
                return
            topo = get_topology_snapshot()
            legs = {link["id"]: link for link in topo["links"] if _is_active_probe(link) and link["src"] == node_id}
            primary, backup = legs.get(primary_id), legs.get(backup_id)
            if (not primary or not backup or primary["chain"] != backup["chain"] or primary["dst"] == backup["dst"]
                    or any(leg["probeMode"] != "echo" or (leg.get("probeNode") or leg["src"]) != node_id
                           for leg in (primary, backup))):
                self._send_json(400, {"error": "invalid_failover_links"})
                return
            status = {key: body[key] for key in fields}
            status.update(chain=primary["chain"], primary_name=node_label(topo["nodes"], primary["dst"]),
                          backup_name=node_label(topo["nodes"], backup["dst"]), return_ready=body.get("return_ready") is True,
                          manual_enabled=bool(control_hash))
            command = record_ix_failover(node_id, status, result)
            self._send_json(200, {"ok": True, "command": command})
            return

        if path == "/api/push":
            if not self._check_bearer():
                self._send_json(401, {"error": "invalid_token"})
                return
            body = self._read_json()
            if not body or not isinstance(body.get("samples"), list):
                self._send_json(400, {"error": "invalid_payload"})
                return
            with TOPO_LOCK:
                link_map = {identifier: l for l in TOPOLOGY_STATE["links"]
                            for identifier in (l["id"], _link_probe_key(l))}
            now = int(time.time())
            rows = []
            seen_srcs = set()
            for item in body["samples"]:
                if not isinstance(item, dict):
                    continue
                lid = str(item.get("link_id", ""))
                meta = link_map.get(lid)
                if not meta or not _is_active_probe(meta):
                    continue
                seen_srcs.add(meta.get("probeNode") or meta["src"])
                ts = int(item.get("ts", now))
                if abs(now - ts) > 300:
                    ts = now
                ok = 1 if item.get("ok") else 0
                rtt = item.get("rtt_ms")
                rtt_val = float(rtt) if (ok == 1 and rtt is not None) else None
                icmp_sent = max(0, int(item.get("icmp_sent", 0)))
                icmp_lost = max(0, min(icmp_sent, int(item.get("icmp_lost", 0))))
                rows.append((ts, _link_probe_key(meta), ok, rtt_val, icmp_sent, icmp_lost))
            ua = self.headers.get("User-Agent", "")
            client_ip = self._global_probe_ip()
            masked_ip = _mask_host_display(client_ip) if client_ip else ""
            for s_id in seen_srcs:
                record_heartbeat(s_id, "push", ua, client_ip)
                if masked_ip:
                    record_probe_ip(s_id, masked_ip)
            if rows:
                insert_samples(rows)
                evaluate_alerts_async()
            self._send_json(200, {"ok": True, "ingested": len(rows)})
            return

        # ---- Authenticated Admin & Topology APIs ----
        if path == "/api/admin/install-cmd":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            node = str(body.get("node", "")).strip()
            kind = str(body.get("kind", "probe")).strip()
            if kind not in ("probe", "uninstall", "echo"):
                self._send_json(400, {"ok": False, "error": "不支持的安装类型"})
                return
            try:
                port = max(1, min(65535, int(body.get("echo_port", 18707))))
            except (ValueError, TypeError):
                port = 18707
            with TOPO_LOCK:
                if kind == "probe" and node not in TOPOLOGY_STATE["nodes"]:
                    self._send_json(404, {"ok": False, "error": "节点不存在"})
                    return
                if kind == "probe" and TOPOLOGY_STATE["nodes"][node].get("kind") == "target":
                    self._send_json(400, {"ok": False, "error": "请在执行反向探测的 VPS 上部署探针"})
                    return
            cfg = get_config()
            exp = int(time.time()) + 600
            base_url = self._public_base_url()

            def signed_command(command_kind: str) -> str:
                sig = sign_install_params(command_kind, node, port, exp, cfg)
                qs = urllib.parse.urlencode({"node": node, "kind": command_kind, "port": str(port), "exp": str(exp), "sig": sig})
                return (
                    f'( link_script=$(curl -fsSL "{base_url}/api/install.sh?{qs}") && '
                    "printf '%s\\n' \"$link_script\" | sudo sh )"
                )

            result = {"ok": True, "command": signed_command(kind), "expires_in": 600}
            if kind == "probe":
                result["uninstall_command"] = signed_command("uninstall")
            self._send_json(200, result)
            return

        if path in ("/api/admin/settings", "/api/admin/notifications"):
            if not self._require_auth():
                return
            body = self._read_json() or {}
            cfg = get_config()
            if "probe_interval_seconds" in body:
                interval = body["probe_interval_seconds"]
                if type(interval) is not int or interval not in PROBE_INTERVALS:
                    self._send_json(400, {"ok": False, "error": "探测间隔须为 15～120 秒，并以 15 秒递增"})
                    return
                cfg["probe_interval_seconds"] = interval
            if "public_readonly" in body:
                cfg["public_readonly"] = bool(body["public_readonly"])
            if "block_private_probe_targets" in body:
                cfg["block_private_probe_targets"] = bool(body["block_private_probe_targets"])
            if "domain" in body:
                dom = str(body["domain"]).strip().rstrip("/")
                dom = re.sub(r"^https?://", "", dom)[:128]
                cfg["domain"] = dom
            acfg = cfg.setdefault("alert", {})
            # Ensure standalone config: strip legacy external file refs if present
            for legacy_k in ("telegram_config_file", "telegram_token_file", "wecom_config_file"):
                acfg.pop(legacy_k, None)
            try:
                cur_policy = get_alert_policy(cfg)
                if "enabled" in body:
                    acfg["enabled"] = bool(body["enabled"])
                if "wecom" in body:
                    acfg["wecom"] = bool(body["wecom"])
                if "telegram" in body:
                    acfg["telegram"] = bool(body["telegram"])
                if "fail_streak" in body:
                    acfg["fail_streak"] = max(1, min(20, int(body["fail_streak"])))
                if "recover_streak" in body:
                    acfg["recover_streak"] = max(1, min(20, int(body["recover_streak"])))
                if "cooldown_seconds" in body:
                    acfg["cooldown_seconds"] = max(60, min(86400, int(body["cooldown_seconds"])))
                if "root_cause_min_links" in body:
                    acfg["root_cause_min_links"] = max(2, min(20, int(body["root_cause_min_links"])))
                if "node_offline_seconds" in body:
                    raw_off = int(body["node_offline_seconds"])
                    acfg["node_offline_seconds"] = 0 if raw_off <= 0 else max(60, min(86400, raw_off))
                if "latency_mode" in body:
                    lm = str(body["latency_mode"]).strip()
                    if lm not in LATENCY_MODE_LABELS:
                        raise ValueError("invalid latency_mode")
                    acfg["latency_mode"] = lm
                if "latency_min_samples" in body:
                    acfg["latency_min_samples"] = max(1, min(20, int(body["latency_min_samples"])))
                if "latency_ratio_pct" in body:
                    acfg["latency_ratio_pct"] = round(max(10.0, min(100.0, float(body["latency_ratio_pct"]))), 2)
                if "consec_fail_error" in body:
                    acfg["consec_fail_error"] = max(1, min(10, int(body["consec_fail_error"])))
                if "fail_min_samples" in body:
                    acfg["fail_min_samples"] = max(1, min(30, int(body["fail_min_samples"])))
                if "icmp_min_sent" in body:
                    acfg["icmp_min_sent"] = max(3, min(100, int(body["icmp_min_sent"])))

                w_fail = round(max(1.0, min(100.0, float(body.get("warn_fail_pct", cur_policy["warn_fail_pct"])))), 2)
                e_fail = round(max(1.0, min(100.0, float(body.get("err_fail_pct", cur_policy["err_fail_pct"])))), 2)
                w_icmp = round(max(1.0, min(100.0, float(body.get("warn_icmp_pct", cur_policy["warn_icmp_pct"])))), 2)
                e_icmp = round(max(1.0, min(100.0, float(body.get("err_icmp_pct", cur_policy["err_icmp_pct"])))), 2)
                if e_fail < w_fail or e_icmp < w_icmp:
                    self._send_json(400, {"ok": False, "error": "异常比例阈值不能低于告警比例阈值"})
                    return
                if "warn_fail_pct" in body:
                    acfg["warn_fail_pct"] = w_fail
                if "err_fail_pct" in body:
                    acfg["err_fail_pct"] = e_fail
                if "warn_icmp_pct" in body:
                    acfg["warn_icmp_pct"] = w_icmp
                if "err_icmp_pct" in body:
                    acfg["err_icmp_pct"] = e_icmp
            except (ValueError, TypeError):
                self._send_json(400, {"ok": False, "error": "告警参数无效"})
                return
            if body.get("clear_telegram_token"):
                acfg["telegram_bot_token"] = ""
            elif "telegram_bot_token" in body and str(body["telegram_bot_token"]).strip():
                acfg["telegram_bot_token"] = str(body["telegram_bot_token"]).strip()
            if "telegram_chat_ids" in body:
                raw_ids = str(body["telegram_chat_ids"]).strip()
                acfg["telegram_chat_ids"] = [x.strip() for x in re.split(r"[,;\s]+", raw_ids) if x.strip()] if raw_ids else []
            if "telegram_api_base" in body:
                tbase = str(body["telegram_api_base"]).strip().rstrip("/")
                if not tbase or tbase.startswith(("https://", "http://")):
                    acfg["telegram_api_base"] = tbase or "https://api.telegram.org"
            if "wecom_corp_id" in body:
                acfg["wecom_corp_id"] = str(body["wecom_corp_id"]).strip()
            if "wecom_agent_id" in body:
                try:
                    acfg["wecom_agent_id"] = max(0, int(body["wecom_agent_id"] or 0))
                except (ValueError, TypeError):
                    pass
            if body.get("clear_wecom_secret"):
                acfg["wecom_secret"] = ""
            elif "wecom_secret" in body and str(body["wecom_secret"]).strip():
                acfg["wecom_secret"] = str(body["wecom_secret"]).strip()
            if "wecom_proxy_base" in body:
                wbase = str(body["wecom_proxy_base"]).strip().rstrip("/")
                if not wbase or wbase.startswith(("https://", "http://")):
                    acfg["wecom_proxy_base"] = wbase or "https://qyapi.weixin.qq.com"
            if "wecom_to_user" in body:
                acfg["wecom_to_user"] = str(body["wecom_to_user"]).strip() or "@all"
            save_config(cfg)
            invalidate_payload_cache()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/admin/events/clear":
            if not self._require_auth():
                return
            with DB_LOCK:
                conn = db_connect()
                try:
                    conn.execute("DELETE FROM alert_events")
                    conn.commit()
                finally:
                    conn.close()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/admin/backups/create":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            try:
                info = create_backup(
                    reason="manual",
                    include_db=bool(body.get("include_db", True)),
                    telegram_push=bool(body.get("telegram_push", False)),
                )
                self._send_json(200, {"ok": True, "backup": info})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return

        if path == "/api/admin/backups/restore":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            try:
                res = restore_backup(str(body.get("name", "")).strip(), restore_db=bool(body.get("restore_db", False)))
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/admin/backups/delete":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            try:
                delete_backup(str(body.get("name", "")).strip())
                self._send_json(200, {"ok": True})
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            return

        if path == "/api/admin/backups/settings":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            cfg = get_config()
            bcfg = cfg.setdefault("backup", {})
            try:
                bcfg["enabled"] = bool(body.get("enabled", bcfg.get("enabled", True)))
                bcfg["interval_hours"] = max(1, min(720, int(body.get("interval_hours", bcfg.get("interval_hours", 24)))))
                bcfg["retention_count"] = max(1, min(100, int(body.get("retention_count", bcfg.get("retention_count", 14)))))
                bcfg["include_db"] = bool(body.get("include_db", bcfg.get("include_db", True)))
                bcfg["telegram_push"] = bool(body.get("telegram_push", bcfg.get("telegram_push", False)))
            except (ValueError, TypeError):
                self._send_json(400, {"ok": False, "error": "备份参数无效"})
                return
            save_config(cfg)
            invalidate_payload_cache()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/admin/ui":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            cfg = get_config()
            uicfg = cfg.setdefault("ui", {})
            if "theme" in body:
                t = str(body["theme"]).strip().lower()
                if t in ("", "dark", "light", "aurora", "cyber", "sunset", "mint"):
                    uicfg["theme"] = t
            if "bgImage" in body:
                bg = str(body["bgImage"]).strip()[:500]
                if not bg or bg.startswith("https://") or bg.startswith("http://") or bg.startswith("/api/bg-image"):
                    uicfg["bg_image"] = bg
            if "bgOpacity" in body:
                try:
                    uicfg["bg_opacity"] = round(max(0.0, min(0.95, float(body["bgOpacity"]))), 2)
                except (ValueError, TypeError):
                    pass
            if "bgBlur" in body:
                try:
                    uicfg["bg_blur"] = max(0, min(24, int(body["bgBlur"])))
                except (ValueError, TypeError):
                    pass
            if "flowAnim" in body:
                uicfg["flow_anim"] = bool(body["flowAnim"])
            if "flowSpeed" in body:
                try:
                    uicfg["flow_speed"] = round(max(0.2, min(2.0, float(body["flowSpeed"]))), 2)
                except (ValueError, TypeError):
                    pass
            save_config(cfg)
            invalidate_payload_cache()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/admin/bg-upload":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            data_url = str(body.get("data_url") or body.get("data") or "")
            m = re.match(r"^data:image/(png|jpeg|jpg|webp|gif);base64,([A-Za-z0-9+/=\s]+)$", data_url)
            if not m:
                self._send_json(400, {"ok": False, "error": "仅支持 PNG / JPG / WebP / GIF 图片"})
                return
            ext_raw = m.group(1)
            ext = ".jpg" if ext_raw in ("jpeg", "jpg") else f".{ext_raw}"
            try:
                img_bytes = base64.b64decode(m.group(2))
            except Exception:
                self._send_json(400, {"ok": False, "error": "图片编码无效"})
                return
            if len(img_bytes) > 3 * 1024 * 1024:
                self._send_json(400, {"ok": False, "error": "图片大小不能超过 3 MB"})
                return
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            for old_ext in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
                old_p = DATA_DIR / f"custom-bg{old_ext}"
                if old_p.exists():
                    old_p.unlink()
            out_p = DATA_DIR / f"custom-bg{ext}"
            out_p.write_bytes(img_bytes)
            os.chmod(out_p, 0o644)
            url = f"/api/bg-image?v={int(time.time())}"
            cfg = get_config()
            cfg.setdefault("ui", {})["bg_image"] = url
            save_config(cfg)
            self._send_json(200, {"ok": True, "url": url})
            return

        if path == "/api/admin/bg-clear":
            if not self._require_auth():
                return
            for old_ext in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
                old_p = DATA_DIR / f"custom-bg{old_ext}"
                if old_p.exists():
                    old_p.unlink()
            cfg = get_config()
            cfg.setdefault("ui", {})["bg_image"] = ""
            save_config(cfg)
            invalidate_payload_cache()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/admin/test-alert":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            ch = str(body.get("channel", "all")).strip().lower()
            if ch not in ("all", "telegram", "wecom"):
                ch = "all"
            cfg = get_config()
            policy = get_alert_policy(cfg)
            topo = get_topology_snapshot()
            n_nodes = len(topo["nodes"])
            n_links = sum(_is_active_probe(l) for l in topo["links"])
            ch_label = {"telegram": "Telegram 机器人", "wecom": "企业微信应用", "all": "全部已启用通道"}[ch]
            ts = dt.datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S (UTC+8)")
            lat_lbl = LATENCY_MODE_LABELS.get(policy["latency_mode"], policy["latency_mode"])
            fields = [
                ("📮", "测试通道", ch_label, False),
                ("📊", "监控概况", f"{n_nodes} 个节点 · {n_links} 条实测链路", True),
                ("⚙️", "防抖策略", f"连错 {policy['fail_streak']} 次告警 · 恢复 {policy['recover_streak']} 次消除 · 冷却 {policy['cooldown_seconds']}s", False),
                ("🎯", "判定口径", f"{lat_lbl} · 连败 {policy['consec_fail_error']} 次异常 · 丢包 {policy['warn_icmp_pct']:g}%/{policy['err_icmp_pct']:g}%", False),
                ("🕒", "发送时间", ts, True),
            ]
            res = dispatch_alert("🔔 通知通道测试成功", fields, force=True, channel=ch, dash_url=self._public_base_url())
            log_alert_event("info", f"test:{ch}", f"🔔 通知通道测试 ({ch_label})", json.dumps(res, ensure_ascii=False), 0)
            self._send_json(200, {"ok": True, "results": res})
            return

        if path in ("/api/admin/password", "/api/admin/account"):
            if not self._require_auth():
                return
            body = self._read_json() or {}
            cur_pw = str(body.get("current_password", ""))
            new_user = str(body.get("new_username", "")).strip()
            new_pw = str(body.get("new_password", ""))
            cfg = get_config()
            if not verify_password(cur_pw, cfg):
                self._send_json(400, {"ok": False, "error": "当前密码错误"})
                return
            if not new_user and not new_pw:
                self._send_json(400, {"ok": False, "error": "请填写要修改的新用户名或新密码"})
                return
            if new_user:
                if not re.match(r"^[A-Za-z0-9._-]{2,32}$", new_user):
                    self._send_json(400, {"ok": False, "error": "用户名须为 2-32 位字母/数字/._-"})
                    return
                cfg["web_username"] = new_user
            if new_pw:
                if len(new_pw) < 6:
                    self._send_json(400, {"ok": False, "error": "新密码长度至少 6 位"})
                    return
                salt = secrets.token_hex(16)
                cfg["web_password_salt"] = salt
                cfg["web_password_hash"] = hash_password(new_pw, salt)
                init_pw = CONFIG_PATH.parent / "initial-password.txt"
                if init_pw.exists():
                    try:
                        init_pw.unlink()
                    except Exception:
                        pass
            save_config(cfg)
            tok = make_session_cookie(cfg)
            cookie = f"lm_session={tok}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age={86400*30}"
            self._send_json(200, {"ok": True, "username": cfg.get("web_username", "admin")}, {"Set-Cookie": cookie})
            return

        if path == "/api/admin/import":
            if not self._require_auth():
                return
            body = self._read_json()
            if not isinstance(body, dict) or not isinstance(body.get("nodes"), dict):
                self._send_json(400, {"ok": False, "error": "无效的拓扑配置 JSON"})
                return
            with TOPO_LOCK:
                TOPOLOGY_STATE.clear()
                TOPOLOGY_STATE.update(_normalize_topology(body))
                _save_topology_unlocked()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/topology/chain/add":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            cid = str(body.get("id", "")).strip().lower()
            cname = str(body.get("name", "")).strip()[:24]
            if cid == "all" or not SLUG_RE.match(cid) or not cname:
                self._send_json(400, {"ok": False, "error": "分组 ID 须为 2-32 位小写字母/数字/-/_ 且名称不能为空"})
                return
            with TOPO_LOCK:
                if any(c["id"] == cid for c in TOPOLOGY_STATE["chains"]):
                    self._send_json(409, {"ok": False, "error": f"分组 ID '{cid}' 已存在"})
                    return
                TOPOLOGY_STATE["chains"].append({"id": cid, "name": cname})
                _save_topology_unlocked()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/topology/chain/update":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            cid = str(body.get("id", "")).strip().lower()
            cname = str(body.get("name", "")).strip()[:24]
            if not cid or not cname:
                self._send_json(400, {"ok": False, "error": "分组名称不能为空"})
                return
            with TOPO_LOCK:
                target = next((c for c in TOPOLOGY_STATE["chains"] if c["id"] == cid), None)
                if not target:
                    self._send_json(404, {"ok": False, "error": "分组不存在"})
                    return
                target["name"] = cname
                _save_topology_unlocked()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/topology/chain/reorder":
            if not self._require_auth():
                return
            body = self._read_json()
            ids = body.get("ids") if isinstance(body, dict) else None
            if not isinstance(ids, list) or any(not isinstance(cid, str) for cid in ids):
                self._send_json(400, {"ok": False, "error": "分组顺序格式无效"})
                return
            with TOPO_LOCK:
                current = TOPOLOGY_STATE["chains"]
                by_id = {chain["id"]: chain for chain in current}
                if len(ids) != len(current) or set(ids) != by_id.keys():
                    self._send_json(409, {"ok": False, "error": "分组列表已变化，请确认当前分组后重试"})
                    return
                chains = [by_id[cid] for cid in ids]
                if chains != current:
                    _save_topology_unlocked({**TOPOLOGY_STATE, "chains": chains})
            self._send_json(200, {"ok": True, "chains": chains})
            return

        if path == "/api/topology/chain/delete":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            cid = str(body.get("id", "")).strip().lower()
            with TOPO_LOCK:
                if len(TOPOLOGY_STATE["chains"]) <= 1:
                    self._send_json(400, {"ok": False, "error": "至少保留一个链路分组"})
                    return
                if not any(c["id"] == cid for c in TOPOLOGY_STATE["chains"]):
                    self._send_json(404, {"ok": False, "error": "分组不存在"})
                    return
                TOPOLOGY_STATE["chains"] = [c for c in TOPOLOGY_STATE["chains"] if c["id"] != cid]
                fallback = TOPOLOGY_STATE["chains"][0]["id"]
                for l in TOPOLOGY_STATE["links"]:
                    if l["chain"] == cid:
                        l["chain"] = fallback
                for n in TOPOLOGY_STATE["nodes"].values():
                    n["chains"] = [c for c in n.get("chains", ["all"]) if c != cid]
                TOPOLOGY_STATE["layout"].pop(cid, None)
                TOPOLOGY_STATE["previousLayout"].pop(cid, None)
                TOPOLOGY_STATE.get("layoutPreferences", {}).pop(cid, None)
                _save_topology_unlocked()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/topology/node/update":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            nid = str(body.get("id", "")).strip()
            new_id = str(body.get("new_id", nid)).strip().lower()
            name = str(body.get("name", "")).strip()[:40]
            if not nid or not name:
                self._send_json(400, {"ok": False, "error": "节点 ID 与名称不能为空"})
                return
            if new_id != nid and not SLUG_RE.match(new_id):
                self._send_json(400, {"ok": False, "error": "新节点 ID 须为 2-32 位小写字母/数字/-/_"})
                return
            flag = str(body.get("flag", "HK")).upper()
            if flag not in VALID_FLAGS:
                self._send_json(400, {"ok": False, "error": "不支持的地区代码"})
                return
            changes = body.get("reverseProbeChanges", {})
            if not isinstance(changes, dict):
                self._send_json(400, {"ok": False, "error": "反向探测 VPS 变更格式无效"})
                return
            enable_vps, pause_vps = changes.get("enable", []), changes.get("pause", [])
            if any(not isinstance(ids, list) or any(not isinstance(v, str) or not v for v in ids)
                   for ids in (enable_vps, pause_vps)) or set(enable_vps).intersection(pause_vps):
                self._send_json(400, {"ok": False, "error": "反向探测 VPS 变更格式无效"})
                return
            enable_vps, pause_vps = list(dict.fromkeys(enable_vps)), list(dict.fromkeys(pause_vps))
            probe_redeploy = False
            synced = []
            binding_result = {}
            kind = str(body.get("kind", "")).strip().lower()
            with TOPO_LOCK:
                topology = copy.deepcopy(TOPOLOGY_STATE)
                nodes, links = topology["nodes"], topology["links"]
                valid_all = {"all"} | {c["id"] for c in topology["chains"]}
                node = nodes.get(nid)
                if not node:
                    self._send_json(404, {"ok": False, "error": "节点不存在"})
                    return
                if new_id != nid and new_id in nodes:
                    self._send_json(409, {"ok": False, "error": f"节点 ID '{new_id}' 已存在"})
                    return
                old_kind = node.get("kind", "server")
                eff_kind = kind if kind in ("server", "target") else old_kind
                if enable_vps or pause_vps:
                    if eff_kind != "target" or any(v == nid or v not in nodes or nodes[v].get("kind") == "target"
                                                   for v in enable_vps + pause_vps):
                        self._send_json(400, {"ok": False, "error": "请重新选择执行反向探测的 VPS，所选节点已删除或已变为客户端"})
                        return
                settings = None
                display_ips = node["displayIps"]
                if "displayIps" in body:
                    try:
                        display_ips = _display_ips(body["displayIps"], strict=True)
                    except ValueError as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                if eff_kind == "target":
                    converting = old_kind != "target"
                    if converting and any(not l.get("mirror_of") and (l.get("probeNode") or l["src"]) == nid for l in links):
                        self._send_json(400, {"ok": False, "error": "请先迁移由此 VPS 执行的探测任务，再切换为公共客户端"})
                        return
                    if converting or any(key in body for key in TARGET_FIELDS):
                        try:
                            settings = _target_settings({**node, **body})
                        except ValueError as exc:
                            self._send_json(400, {"ok": False, "error": str(exc)})
                            return
                    if enable_vps and not (settings or node).get("targetHost"):
                        self._send_json(400, {"ok": False, "error": "请先填写真实客户端 IP 或域名"})
                        return
                settings_changed = settings is not None and any(node.get(key) != value for key, value in settings.items())
                node["kind"] = eff_kind
                node["name"] = name
                node["flag"] = flag
                node["role"] = _node_role(body.get("role", node["role"]), "客户端" if eff_kind == "target" else "节点")
                node["sub"] = str(body.get("sub", node["sub"])).strip()[:80]
                old_col = node["col"]
                col = _node_column(body.get("col"), old_col)
                if col != old_col and TEST_POINT_COLUMN in (old_col, col):
                    for cmap in _layout_maps(topology):
                        cmap.pop(nid, None)
                node["col"] = col
                node["entry"] = bool(body.get("entry", node["entry"]))
                if "alertEnabled" in body:
                    node["alertEnabled"] = bool(body["alertEnabled"])
                ips = node["ips"]
                if settings:
                    node.update(settings)
                    ips = _single_display_ip(_mask_host_display(node["targetHost"]))
                elif eff_kind == "server":
                    for tk in TARGET_FIELDS:
                        node.pop(tk, None)
                    if old_kind == "target":
                        ips = {}
                node.update(_node_ip_fields(ips, display_ips))
                if isinstance(body.get("chains"), list):
                    ch = [c for c in body["chains"] if c in valid_all]
                    if "all" not in ch:
                        ch.insert(0, "all")
                    node["chains"] = ch
                if new_id != nid:
                    node["id"] = new_id
                    topology["nodes"] = {
                        (new_id if k == nid else k): v
                        for k, v in nodes.items()
                    }
                    for l in links:
                        if l["src"] == nid:
                            l["src"] = new_id
                            if not l.get("mirror_of") and not l.get("probeNode"):
                                probe_redeploy = True
                        if l["dst"] == nid:
                            l["dst"] = new_id
                        if l.get("probeNode") == nid:
                            l["probeNode"] = new_id
                            if not l.get("mirror_of"):
                                probe_redeploy = True
                    for cmap in _layout_maps(topology):
                        if nid in cmap:
                            cmap[new_id] = cmap.pop(nid)
                    for preference in topology.get("layoutPreferences", {}).values():
                        preference["priority"] = [new_id if node_id == nid else node_id
                                                  for node_id in preference["priority"]]
                if settings_changed:
                    probe_settings = _target_link_settings(node)
                    for l in links:
                        if _is_reverse_probe(l, new_id):
                            method = l["method"]
                            l.update(probe_settings)
                            if method not in ICMP_METHODS and method not in TCP_METHODS:
                                l["method"] = method
                            synced.append(l)
                if enable_vps or pause_vps:
                    binding_result = _update_reverse_probe_bindings(topology, node, enable_vps, pause_vps)
                synced_links = sum(_is_active_probe(l) for l in synced)
                _save_topology_unlocked(topology)
            if new_id != nid:
                with HB_LOCK:
                    if nid in NODE_HEARTBEATS:
                        NODE_HEARTBEATS[new_id] = NODE_HEARTBEATS.pop(nid)
                with DB_LOCK:
                    conn = db_connect()
                    try:
                        conn.execute("UPDATE alert_state SET key = ? WHERE key = ?", (f"dst:{new_id}", f"dst:{nid}"))
                        conn.execute("UPDATE alert_state SET key = ? WHERE key = ?", (f"probe:{new_id}", f"probe:{nid}"))
                        conn.execute("UPDATE tg_callback_keys SET alert_key = ? WHERE alert_key = ?", (f"dst:{new_id}", f"dst:{nid}"))
                        conn.execute("UPDATE tg_callback_keys SET alert_key = ? WHERE alert_key = ?", (f"probe:{new_id}", f"probe:{nid}"))
                        conn.commit()
                    finally:
                        conn.close()
            self._send_json(200, {"ok": True, "id": new_id, "renamed": new_id != nid,
                                  "probeRedeployNeeded": probe_redeploy, "syncedLinks": synced_links, **binding_result})
            return

        if path == "/api/topology/node/add":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            nid = str(body.get("id", "")).strip().lower()
            name = str(body.get("name", "")).strip()[:40]
            if not SLUG_RE.match(nid):
                self._send_json(400, {"ok": False, "error": "节点 ID 须为 2-32 位小写字母/数字/-/_"})
                return
            if not name:
                self._send_json(400, {"ok": False, "error": "节点显示名称不能为空"})
                return
            flag = str(body.get("flag", "HK")).upper()
            if flag not in VALID_FLAGS:
                flag = "HK"
            kind = str(body.get("kind", "server")).strip().lower()
            if kind not in ("server", "target"):
                kind = "server"
            col = _node_column(body.get("col"), TEST_POINT_COLUMN if kind == "target" else 3)
            settings = {}
            bind_nodes = []
            ips, display_ips = {}, {}
            if kind == "target":
                try:
                    settings = _target_settings(body)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                ips = _single_display_ip(_mask_host_display(settings["targetHost"]))
                if isinstance(body.get("bindNodes"), list):
                    bind_nodes = list(dict.fromkeys(str(dst_id).strip() for dst_id in body["bindNodes"]))
            if "displayIps" in body:
                try:
                    display_ips = _display_ips(body["displayIps"], strict=True)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
            with TOPO_LOCK:
                topology = copy.deepcopy(TOPOLOGY_STATE)
                nodes = topology["nodes"]
                if nid in nodes:
                    self._send_json(409, {"ok": False, "error": f"节点 ID '{nid}' 已存在"})
                    return
                if any(dst_id not in nodes or nodes[dst_id].get("kind") == "target" for dst_id in bind_nodes):
                    self._send_json(400, {"ok": False, "error": "请重新选择执行反向探测的 VPS，所选节点已删除或已变为客户端"})
                    return
                valid_all = {"all"} | {c["id"] for c in topology["chains"]}
                ch_raw = body.get("chains") if isinstance(body.get("chains"), list) else ["all"]
                chains = [c for c in ch_raw if c in valid_all]
                if "all" not in chains:
                    chains.insert(0, "all")
                nodes[nid] = {
                    "id": nid,
                    "name": name,
                    "kind": kind,
                    "flag": flag,
                    "role": _node_role(body.get("role", ""), "客户端" if kind == "target" else "落地"),
                    "sub": str(body.get("sub", "")).strip()[:80],
                    **_node_ip_fields(ips, display_ips),
                    "col": col,
                    "entry": bool(body.get("entry", col == 0)),
                    "alertEnabled": bool(body.get("alertEnabled", True)),
                    "chains": chains,
                    **settings,
                }
                if bind_nodes:
                    try:
                        warn_ms = max(1, int(body.get("warnMs", 220)))
                        err_ms = max(warn_ms, int(body.get("errMs", 350)))
                    except (ValueError, TypeError):
                        warn_ms, err_ms = 220, 350
                    _add_reverse_probe_links(topology, nodes[nid], bind_nodes, warn_ms, err_ms)
                _save_topology_unlocked(topology)
            self._send_json(200, {"ok": True, "id": nid, "createdLinks": len(bind_nodes)})
            return

        if path == "/api/topology/node/delete":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            nid = str(body.get("id", "")).strip()
            with TOPO_LOCK:
                if nid not in TOPOLOGY_STATE["nodes"]:
                    self._send_json(404, {"ok": False, "error": "节点不存在"})
                    return
                del TOPOLOGY_STATE["nodes"][nid]
                removed_links = [l for l in TOPOLOGY_STATE["links"] if l["src"] == nid or l["dst"] == nid]
                removed_lids = {l["id"] for l in removed_links}
                removed_probe_keys = [_link_probe_key(l) for l in removed_links if not l.get("mirror_of")]
                TOPOLOGY_STATE["links"] = [
                    l for l in TOPOLOGY_STATE["links"]
                    if l["id"] not in removed_lids and l.get("mirror_of") not in removed_lids
                ]
                for cmap in _layout_maps(TOPOLOGY_STATE):
                    cmap.pop(nid, None)
                for preference in TOPOLOGY_STATE.get("layoutPreferences", {}).values():
                    preference["priority"] = [node_id for node_id in preference["priority"] if node_id != nid]
                _save_topology_unlocked()
            with HB_LOCK:
                NODE_HEARTBEATS.pop(nid, None)
            with LATEST_LOCK:
                for pk in removed_probe_keys:
                    LATEST_SAMPLE_CACHE.pop(pk, None)
            _delete_alert_state_keys([f"dst:{nid}", f"probe:{nid}"] + [f"link:{pk}" for pk in removed_probe_keys])
            self._send_json(200, {"ok": True})
            return

        if path == "/api/topology/link/alert-policy":
            if not self._require_auth():
                return
            body = self._read_json()
            if not isinstance(body, dict):
                self._send_json(400, {"error": "请提供链路判定设置"})
                return
            ids, mode = body.get("ids"), body.get("mode")
            if not isinstance(ids, list) or not ids or not all(isinstance(lid, str) and lid for lid in ids) or mode not in LINK_ALERT_MODES:
                self._send_json(400, {"error": "请选择链路和有效的判定方式"})
                return
            count = body.get("consecutiveFailures", DEFAULT_LINK_OUTAGE_FAILURES)
            if mode == "consecutive" and (type(count) is not int or not 1 <= count <= 10):
                self._send_json(400, {"error": "连续失败次数须为 1–10 的整数"})
                return
            selected = set(ids)
            changed = 0
            with ALERT_LOCK, TOPO_LOCK:
                topology = copy.deepcopy(TOPOLOGY_STATE)
                links = [l for l in topology["links"] if l["id"] in selected and not l.get("mirror_of")]
                if len(links) != len(selected):
                    self._send_json(409, {"error": "部分链路已变更，请刷新后重新选择"})
                    return
                since = int(time.time())
                for link in links:
                    if link.get("alertMode", "standard") == mode and (mode != "consecutive" or link.get("alertConsecutiveFailures") == count):
                        continue
                    link.pop("alertMode", None)
                    link.pop("alertConsecutiveFailures", None)
                    if mode != "standard":
                        link["alertMode"] = mode
                    if mode == "consecutive":
                        link["alertConsecutiveFailures"] = count
                    link["alertPolicyRev"] = secrets.token_hex(8)
                    link["alertPolicySince"] = since
                    changed += 1
                if changed:
                    _save_topology_unlocked(topology)
            self._send_json(200, {"ok": True, "changed": changed})
            return

        if path == "/api/topology/link/update":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            lid = str(body.get("id", "")).strip()
            new_id = str(body.get("new_id", lid)).strip().lower()
            if new_id != lid and not SLUG_RE.fullmatch(new_id):
                self._send_json(400, {"ok": False, "error": "新链路 ID 须以小写字母或数字开头，共 2–32 位，可用小写字母、数字、- 和 _"})
                return
            with TOPO_LOCK:
                topology = copy.deepcopy(TOPOLOGY_STATE)
                links = topology["links"]
                nodes = topology["nodes"]
                valid_c = {c["id"] for c in topology["chains"]}
                target = next((l for l in links if l["id"] == lid), None)
                if not target:
                    self._send_json(404, {"ok": False, "error": "链路不存在"})
                    return
                if new_id != lid and new_id in _link_ids([l for l in links if l is not target]):
                    self._send_json(409, {"ok": False, "error": f"链路 ID '{new_id}' 已存在"})
                    return
                try:
                    warn_ms = int(body.get("warnMs", target["warnMs"]))
                    err_ms = int(body.get("errMs", target["errMs"]))
                    stale_sec = int(body.get("staleSec", target["staleSec"]))
                except (ValueError, TypeError):
                    self._send_json(400, {"ok": False, "error": "阈值必须为整数"})
                    return
                if warn_ms < 1 or err_ms < warn_ms or stale_sec < 60:
                    self._send_json(400, {"ok": False, "error": "需满足 告警阈值 ≥ 1、异常阈值 ≥ 告警阈值、离线判定 ≥ 60s"})
                    return
                old_src, old_dst = target["src"], target["dst"]
                src = str(body.get("src", old_src)).strip()
                dst = str(body.get("dst", old_dst)).strip()
                changed_endpoints = (src, dst) != (old_src, old_dst)
                if src not in nodes or dst not in nodes or src == dst:
                    self._send_json(400, {"ok": False, "error": "请选择两个不同且存在的源节点与目标节点"})
                    return
                if "probeNode" in body or changed_endpoints:
                    requested = str(body.get("probeNode", target.get("probeNode")) or "").strip()
                    # Older links may already name a public point as the runner.
                    # Preserve that assignment unless the editor selects another option.
                    old_runner = target.get("probeNode") or old_src
                    if requested != old_runner or changed_endpoints:
                        try:
                            target["probeNode"] = _resolve_link_probe_node(nodes, src, dst, requested)
                        except ValueError as exc:
                            self._send_json(400, {"ok": False, "error": str(exc)})
                            return
                if any(key in body for key in LINK_PROBE_FIELDS):
                    try:
                        target.update(_link_probe_settings({**target, **body}, allow_empty=True))
                    except ValueError as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return
                target["src"], target["dst"] = src, dst
                target["warnMs"] = warn_ms
                target["errMs"] = err_ms
                target["staleSec"] = stale_sec
                target["alertEnabled"] = bool(body.get("alertEnabled", target.get("alertEnabled", True)))
                if "alertMode" in body and not target.get("mirror_of"):
                    req_mode = str(body.get("alertMode") or "standard").strip().lower()
                    if req_mode not in LINK_ALERT_MODES:
                        self._send_json(400, {"ok": False, "error": "无效的链路判定方式"})
                        return
                    req_count = body.get("alertConsecutiveFailures", target.get("alertConsecutiveFailures", DEFAULT_LINK_OUTAGE_FAILURES))
                    if req_mode == "consecutive" and (type(req_count) is not int or not 1 <= req_count <= 10):
                        self._send_json(400, {"ok": False, "error": "连续失败次数须为 1–10 的整数"})
                        return
                    if target.get("alertMode", "standard") != req_mode or (
                        req_mode == "consecutive" and target.get("alertConsecutiveFailures") != req_count
                    ):
                        target.pop("alertMode", None)
                        target.pop("alertConsecutiveFailures", None)
                        if req_mode != "standard":
                            target["alertMode"] = req_mode
                        if req_mode == "consecutive":
                            target["alertConsecutiveFailures"] = req_count
                        target["alertPolicyRev"] = secrets.token_hex(8)
                        target["alertPolicySince"] = int(time.time())
                target["method"] = str(body.get("method", target["method"])).strip()[:20] or target["method"]
                port = "ICMP" if target["probeMode"] == "icmp" else str(target["probePort"])
                if "probePort" in body or "probeMode" in body:
                    target["port"] = port
                target["port"] = str(body.get("port", target["port"])).strip()[:16] or target["port"]
                target["note"] = str(body.get("note", target["note"])).strip()[:240]
                chain = str(body.get("chain", "")).strip().lower()
                if chain in valid_c:
                    target["chain"] = chain
                for end_id in (src, dst):
                    if target["chain"] not in nodes[end_id]["chains"]:
                        nodes[end_id]["chains"].append(target["chain"])
                if new_id != lid:
                    probe_key = _link_probe_key(target)
                    target["id"] = new_id
                    if new_id == probe_key:
                        target.pop("probeKey", None)
                    elif not target.get("mirror_of"):
                        target["probeKey"] = probe_key
                for ml in links:
                    if ml.get("mirror_of") == lid:
                        if changed_endpoints:
                            endpoint_changes = {old_src: src, old_dst: dst}
                            ml["src"] = endpoint_changes.get(ml["src"], ml["src"])
                            ml["dst"] = endpoint_changes.get(ml["dst"], ml["dst"])
                        ml["mirror_of"] = new_id
                        ml["warnMs"] = warn_ms
                        ml["errMs"] = err_ms
                        ml["staleSec"] = stale_sec
                        ml["alertEnabled"] = target["alertEnabled"]
                _save_topology_unlocked(topology)
            self._send_json(200, {"ok": True, "id": new_id})
            return

        if path == "/api/topology/link/add":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            lid = str(body.get("id", "")).strip().lower()
            src = str(body.get("src", "")).strip()
            dst = str(body.get("dst", "")).strip()
            if not SLUG_RE.match(lid):
                self._send_json(400, {"ok": False, "error": "链路 ID 须为 2-32 位小写字母/数字/-/_"})
                return
            if src == dst:
                self._send_json(400, {"ok": False, "error": "源节点与目标节点不能相同"})
                return
            try:
                warn_ms = max(1, int(body.get("warnMs", 50)))
                err_ms = max(warn_ms, int(body.get("errMs", 100)))
                stale_sec = max(60, int(body.get("staleSec", 180)))
            except (ValueError, TypeError):
                self._send_json(400, {"ok": False, "error": "阈值必须为整数"})
                return
            method = str(body.get("method", "TCPing")).strip()[:20] or "TCPing"
            probe_node = str(body.get("probeNode") or "").strip()
            probe_mode = str(body.get("probeMode", "echo" if method in ("1B Echo", "穿透测速") else ("icmp" if method in ICMP_METHODS else "tcp"))).strip().lower()
            legacy_port = re.sub(r"\D", "", str(body.get("port", ""))[:16]) or "443"
            default_ipv6 = method in ICMP_METHODS | TCP_METHODS and method.endswith("6")
            try:
                probe = _link_probe_settings({
                    "probePort": legacy_port, "probeIpv6": default_ipv6, **body, "probeMode": probe_mode,
                }, allow_empty=True)
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return
            port = "ICMP" if probe_mode == "icmp" else str(probe["probePort"])
            port_str = str(body.get("port", port)).strip()[:16] or port
            with TOPO_LOCK:
                topology = copy.deepcopy(TOPOLOGY_STATE)
                nodes, links = topology["nodes"], topology["links"]
                valid_c = {c["id"] for c in topology["chains"]}
                chain = str(body.get("chain", "")).strip().lower()
                if chain not in valid_c:
                    chain = topology["chains"][0]["id"]
                if src not in nodes or dst not in nodes:
                    self._send_json(400, {"ok": False, "error": "源节点或目标节点不存在"})
                    return
                if lid in _link_ids(links):
                    self._send_json(409, {"ok": False, "error": f"链路 ID '{lid}' 已存在"})
                    return
                try:
                    probe_node = _resolve_link_probe_node(nodes, src, dst, probe_node)
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                new_link_obj = {
                    "id": lid,
                    "src": src,
                    "dst": dst,
                    "chain": chain,
                    "method": method,
                    "port": port_str,
                    "probeNode": probe_node,
                    **probe,
                    "warnMs": warn_ms,
                    "errMs": err_ms,
                    "staleSec": stale_sec,
                    "alertEnabled": bool(body.get("alertEnabled", True)),
                    "note": str(body.get("note", "")).strip()[:240],
                }
                req_mode = str(body.get("alertMode") or "standard").strip().lower()
                if req_mode not in LINK_ALERT_MODES:
                    self._send_json(400, {"ok": False, "error": "无效的链路判定方式"})
                    return
                if req_mode != "standard":
                    new_link_obj["alertMode"] = req_mode
                if req_mode == "consecutive":
                    req_count = body.get("alertConsecutiveFailures", DEFAULT_LINK_OUTAGE_FAILURES)
                    if type(req_count) is not int or not 1 <= req_count <= 10:
                        self._send_json(400, {"ok": False, "error": "连续失败次数须为 1–10 的整数"})
                        return
                    new_link_obj["alertConsecutiveFailures"] = req_count
                links.append(new_link_obj)
                for end_id in (src, dst):
                    nd = nodes[end_id]
                    if chain not in nd["chains"]:
                        nd["chains"].append(chain)
                _save_topology_unlocked(topology)
            self._send_json(200, {"ok": True, "id": lid})
            return

        if path == "/api/topology/link/delete":
            if not self._require_auth():
                return
            body = self._read_json() or {}
            lid = str(body.get("id", "")).strip()
            with TOPO_LOCK:
                removed_links = [l for l in TOPOLOGY_STATE["links"] if l["id"] == lid]
                if not removed_links:
                    self._send_json(404, {"ok": False, "error": "链路不存在"})
                    return
                TOPOLOGY_STATE["links"] = [
                    l for l in TOPOLOGY_STATE["links"]
                    if l["id"] != lid and l.get("mirror_of") != lid
                ]
                _save_topology_unlocked()
            removed_probe_keys = [_link_probe_key(l) for l in removed_links if not l.get("mirror_of")]
            with LATEST_LOCK:
                for pk in removed_probe_keys:
                    LATEST_SAMPLE_CACHE.pop(pk, None)
            _delete_alert_state_keys([f"link:{pk}" for pk in removed_probe_keys])
            self._send_json(200, {"ok": True})
            return

        if path == "/api/topology/layout/preferences":
            if not self._require_auth():
                return
            body = self._read_json()
            if not isinstance(body, dict) or body.get("style") not in LAYOUT_STYLES:
                self._send_json(400, {"ok": False, "error": "请选择有效的整理方式"})
                return
            chain = str(body.get("chain", "")).strip()
            priority = body.get("priority")
            with TOPO_LOCK:
                valid_all = {"all"} | {c["id"] for c in TOPOLOGY_STATE["chains"]}
                if chain not in valid_all or not isinstance(priority, list) or any(
                        not isinstance(nid, str) or nid not in TOPOLOGY_STATE["nodes"] for nid in priority):
                    self._send_json(400, {"ok": False, "error": "分组或优先节点已变化，请刷新后重试"})
                    return
                preference = _normalize_layout_preference(body, TOPOLOGY_STATE["nodes"])
                current = TOPOLOGY_STATE.get("layoutPreferences", {})
                if current.get(chain) != preference:
                    topology = {**TOPOLOGY_STATE, "layoutPreferences": {**current, chain: preference}}
                    _save_topology_unlocked(topology)
            self._send_json(200, {"ok": True, "preference": preference})
            return

        if path in ("/api/topology/layout/save", "/api/topology/layout/reset", "/api/topology/layout/restore"):
            if not self._require_auth():
                return
            body = self._read_json() or {}
            action = path.rsplit("/", 1)[1]
            chain = str(body.get("chain", "" if action == "reset" else "all")).strip()
            with TOPO_LOCK:
                valid_all = {"all"} | {c["id"] for c in TOPOLOGY_STATE["chains"]}
                if chain not in valid_all and (action != "reset" or chain):
                    self._send_json(400, {"ok": False, "error": "布局参数无效"})
                    return
                topology = copy.deepcopy(TOPOLOGY_STATE)
                if action == "save":
                    raw = body.get("positions")
                    if not isinstance(raw, dict):
                        self._send_json(400, {"ok": False, "error": "布局参数无效"})
                        return
                    positions = _normalize_layout_positions(raw, topology["nodes"])
                elif action == "restore":
                    if not _has_previous_layout(topology, chain):
                        self._send_json(409, {"ok": False, "error": "当前视图没有可返回的布局"})
                        return
                    positions = topology["previousLayout"][chain]
                else:
                    positions = {}
                views = [chain] if chain else list(topology["layout"])
                changed = False
                for view in views:
                    if _set_group_layout(topology, view, positions):
                        changed = True
                if changed:
                    _save_topology_unlocked(topology)
                restorable = _has_previous_layout(topology, chain)
                previous_positions = topology["previousLayout"].get(chain) if restorable else None
            self._send_json(200, {"ok": True, "positions": positions, "canRestore": restorable,
                                  "previousPositions": previous_positions})
            return

        self._send_json(404, {"error": "not_found"})


def prune_loop() -> None:
    while True:
        time.sleep(3600)
        try:
            prune_old_samples()
        except Exception as exc:
            print(f"[prune] error: {exc}", flush=True)


def alert_watchdog_loop() -> None:
    while True:
        time.sleep(30)
        try:
            _evaluate_alerts()
        except Exception as exc:
            print(f"[alert-watchdog] error: {exc}", flush=True)


def telegram_poller_loop() -> None:
    """Long-poll Telegram Bot callback_query updates for inline alert mute buttons."""
    last_token = ""
    conflict_logged = False
    try:
        offset = int(_meta_get("tg_update_offset", "0") or 0)
    except (ValueError, TypeError):
        offset = 0

    while True:
        try:
            cfg = get_config()
            acfg = cfg.get("alert", {})
            if not acfg.get("enabled", True) or not acfg.get("telegram", False):
                time.sleep(5)
                continue
            token, chat_ids, _ = _resolve_telegram_creds(acfg)
            if not token or not chat_ids:
                time.sleep(5)
                continue
            if token != last_token:
                last_token = token
                conflict_logged = False

            resp = _telegram_api(
                "getUpdates",
                {"offset": offset, "timeout": 25, "allowed_updates": ["callback_query"]},
                acfg,
                timeout=35,
            )
            conflict_logged = False
            updates = resp.get("result") or []
            if updates:
                for upd in updates:
                    upd_id = int(upd.get("update_id") or 0)
                    if upd_id >= offset:
                        offset = upd_id + 1
                    cq = upd.get("callback_query")
                    if isinstance(cq, dict):
                        try:
                            _handle_telegram_callback(cq, acfg)
                        except Exception as exc:
                            print(f"[tg-poller] callback error: {exc}", flush=True)
                _meta_set("tg_update_offset", str(offset))
        except urllib.error.HTTPError as exc:
            if exc.code == 409:
                if not conflict_logged:
                    print("[tg-poller] getUpdates 409 conflict (webhook or another poller active), backing off", flush=True)
                    conflict_logged = True
                time.sleep(30)
            else:
                print(f"[tg-poller] HTTP {exc.code}: {exc.reason}", flush=True)
                time.sleep(5)
        except Exception as exc:
            print(f"[tg-poller] error: {exc}", flush=True)
            time.sleep(5)


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "--test-alert":
        cfg = load_config()
        ts = dt.datetime.now(CST).strftime("%Y-%m-%d %H:%M:%S (UTC+8)")
        fields = [
            ("📮", "测试通道", "CLI 全通道自检", False),
            ("🕒", "发送时间", ts, True),
        ]
        res = dispatch_alert("🔔 通知通道测试成功", fields, force=True)
        print("Test alert result:", json.dumps(res, ensure_ascii=False))
        return

    cfg = load_config()
    load_topology()
    init_db()
    threading.Thread(target=prune_loop, daemon=True).start()
    threading.Thread(target=backup_loop, daemon=True).start()
    threading.Thread(target=alert_watchdog_loop, daemon=True).start()
    threading.Thread(target=telegram_poller_loop, daemon=True).start()
    listen_host = cfg.get("listen_host", "127.0.0.1")
    listen_port = int(cfg.get("listen_port", 18860))
    server = ThreadedHTTPServer((listen_host, listen_port), Handler)
    print(f"link-monitor listening on {listen_host}:{listen_port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
