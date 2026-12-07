#!/usr/bin/env python3
"""Check two IX paths locally and steer new connections from one Realm endpoint."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import urllib.request


TABLE = "link_ix_failover"
SIDES = ("primary", "backup")
FAILS = 3
READY = 3
RETURN_READY = 12
MAX_GAP = 20


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_state(path, state):
    temp = path.with_suffix(".tmp")
    with os.fdopen(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as file:
        json.dump(state, file)
    os.replace(temp, path)


def check_path(address, echo_port, service_port):
    try:
        with socket.create_connection((address, echo_port), timeout=2) as echo:
            echo.sendall(b"P")
            if echo.recv(1) != b"P":
                return False
        with socket.create_connection((address, service_port), timeout=2):
            return True
    except OSError:
        return False


def update_streak(previous, success):
    return min(RETURN_READY, max(0, previous) + 1) if success else max(-FAILS, min(0, previous) - 1)


def switch_reason(streaks, selected):
    if streaks["primary"] <= -FAILS and streaks["backup"] <= -FAILS:
        return "both-down"
    if selected == "primary" and streaks["primary"] <= -FAILS and streaks["backup"] >= READY:
        return "failover"
    return "hold"


def nft(*args, rules=None):
    return subprocess.run(["nft", *args], input=rules, capture_output=True, text=True, timeout=5,
                          env={**os.environ, "LC_ALL": "C"})


def backup_rules(primary, backup, port, cgroup, installed):
    lines = [f"delete table ip {TABLE}"] if installed else []
    lines.extend([f"table ip {TABLE} {{", "  chain output {",
                  "    type nat hook output priority -105; policy accept;"])
    for protocol in ("tcp", "udp"):
        lines.append(f'    socket cgroupv2 level 2 "{cgroup}" ip daddr {primary} '
                     f'{protocol} dport {port} dnat to {backup}:{port}')
    return "\n".join(lines + ["  }", "}", ""])


def table_installed():
    result = nft("list", "table", "ip", TABLE)
    if result.returncode and "No such file or directory" not in result.stderr:
        raise RuntimeError("cannot inspect the dedicated nftables table")
    return result.returncode == 0


def apply_rules(rules, check_only=False):
    result = nft(*(["-c"] if check_only else []), "-f", "-", rules=rules)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "nftables transaction failed")


def verify_realm(config, primary, port):
    if subprocess.run(["systemctl", "is-active", "--quiet", "realm.service"], timeout=5).returncode:
        raise RuntimeError("realm.service is unavailable")
    path = Path(config.get("realm_config", "/etc/realm/config.json"))
    upstream = f"{primary}:{port}"
    endpoints = read_json(path)["endpoints"]
    matching = [item for item in endpoints if item.get("remote") == upstream or upstream in item.get("extra_remotes", [])]
    if (len(matching) != 1 or matching[0].get("remote") != upstream or matching[0].get("extra_remotes")
            or not matching[0]["listen"].endswith(f":{port}")):
        raise RuntimeError("Realm business endpoint no longer matches the configured primary")
    group = subprocess.check_output(["systemctl", "show", "realm.service", "-p", "ControlGroup", "--value"],
                                    text=True, timeout=5).strip()
    if group != "/system.slice/realm.service":
        raise RuntimeError("unexpected Realm control group")
    return group, Path("/sys/fs/cgroup" + group).stat().st_ino


def report(config, state):
    def health(side):
        streak = state["streaks"][side]
        return "up" if streak >= READY else "down" if streak <= -FAILS else "checking"

    probe = read_json(Path(config.get("probe_config", "/etc/link-probe.json")))
    payload = {"node": probe["node_id"], "mode": config["mode"], "active": state["active"],
               "decision": state["decision"], "return_ready": state["streaks"]["primary"] >= RETURN_READY,
               **{f"{side}_link": config[side]["link"] for side in SIDES},
               **{f"{side}_health": health(side) for side in SIDES}}
    headers = {"Authorization": "Bearer " + probe["push_token"], "Content-Type": "application/json"}
    if config.get("control_token"):
        headers["X-Link-IX-Control"] = config["control_token"]
        if state.get("command_result"):
            payload["command_result"] = state["command_result"]
    request = urllib.request.Request(probe["server_url"].rstrip("/") + "/api/probe/ix-failover",
                                     data=json.dumps(payload).encode(), method="POST", headers=headers)
    with urllib.request.urlopen(request, timeout=2) as response:
        return json.load(response).get("command")


def finish_command(state, command, result):
    state.pop("command_inflight", None)
    state["command_result"] = {"id": command["id"], "state": result}
    if result == "applied":
        state.update(active=command["target"], selected=command["target"], return_pending=False, decision="hold")


def execute_command(config, path, state, command, make_backup_rules):
    if not isinstance(command, dict) or not isinstance(command.get("id"), str) or not re.fullmatch(r"[0-9a-f]{32}", command["id"]):
        return False
    target = command.get("target")
    expires = command.get("expires_at")
    if target not in SIDES or type(expires) is not int or command["id"] == (state.get("command_result") or {}).get("id"):
        return False
    if expires - time.time() <= 5:
        result = "expired"
    elif target == state["active"]:
        result = "applied"
    elif config["mode"] != "auto" or state["streaks"][target] < (RETURN_READY if target == "primary" else READY):
        result = "unhealthy"
    else:
        # Reconcile a stopped run against the actual nftables state on the next tick.
        state["command_inflight"] = {"id": command["id"], "target": target}
        write_state(path, state)
        installed = table_installed()
        if target == "backup":
            apply_rules(make_backup_rules(installed))
        elif installed:
            apply_rules(f"delete table ip {TABLE}\n")
        result = "applied"
    finish_command(state, command, result)
    write_state(path, state)
    print(f"IX manual switch target={target} result={result}", flush=True)
    return True


def run(config, path, check_only=False, return_primary=False):
    if config["mode"] not in ("observe", "auto"):
        raise ValueError("mode must be observe or auto")
    primary, backup = (str(ipaddress.IPv4Address(config[side]["host"])) for side in SIDES)
    port, echo_port = (int(config[key]) for key in ("service_port", "echo_port"))
    if primary == backup or not 0 < port <= 65535 or not 0 < echo_port <= 65535 or port == echo_port:
        raise ValueError("invalid IX peer or port")
    cgroup, group_id = verify_realm(config, primary, port)
    installed = table_installed()

    def make_backup_rules(table_exists):
        return backup_rules(primary, backup, port, cgroup, table_exists)

    if check_only:
        apply_rules(make_backup_rules(installed), check_only=True)
        return

    state = read_json(path) if path.exists() else {}
    # A changed cgroup or deleted table makes new connections use the original Realm upstream.
    active = "backup" if installed and state.get("cgroup_id") == group_id else "primary"
    if state.get("command_inflight"):
        command = state["command_inflight"]
        finish_command(state, command, "applied" if active == command["target"] else "failed")
        write_state(path, state)
    selected = state.get("selected", "primary")
    now = int(time.time())
    previous = state.get("streaks", {}) if 0 <= now - state.get("checked_at", 0) <= MAX_GAP else {}
    with ThreadPoolExecutor(max_workers=2) as pool:
        checks = pool.map(lambda host: check_path(host, echo_port, port), (primary, backup))
        streaks = {side: update_streak(previous.get(side, 0), ok) for side, ok in zip(SIDES, checks)}
    decision = switch_reason(streaks, selected)
    return_pending = state.get("return_pending", False)
    if return_primary and streaks["primary"] < RETURN_READY:
        raise RuntimeError(f"manual return requires {RETURN_READY} consecutive healthy primary checks")
    if (return_primary or return_pending) and streaks["primary"] >= RETURN_READY:
        state.update(selected="primary", return_pending=True)
        write_state(path, state)
        if installed:
            apply_rules(f"delete table ip {TABLE}\n")
        active = selected = "primary"
        decision = "hold"
        return_pending = False
    elif config["mode"] == "auto" and not return_pending and active != "backup" and (
        decision == "failover" or (selected == "backup" and streaks["backup"] >= READY)
    ):
        # Persist the destination first, so a stopped or interrupted run can safely retry.
        state["selected"] = "backup"
        write_state(path, state)
        apply_rules(make_backup_rules(installed))
        active = selected = "backup"
        decision = "hold"

    updated = {"active": active, "selected": selected, "cgroup_id": group_id, "streaks": streaks,
               "checked_at": now, "decision": decision, "return_pending": return_pending,
               "reported_at": state.get("reported_at", 0), "command_result": state.get("command_result")}
    write_state(path, updated)
    changed = any(updated[key] != state.get(key) for key in ("active", "decision"))
    control_enabled = bool(config.get("control_token"))
    if control_enabled or changed or now - updated["reported_at"] >= 15:
        try:
            command = report(config, updated)
        except (KeyError, OSError, ValueError) as error:
            print(f"Status report failed: {type(error).__name__}", flush=True)
        else:
            updated["reported_at"] = now
            write_state(path, updated)
            if control_enabled and execute_command(config, path, updated, command, make_backup_rules):
                try:
                    report(config, updated)
                except (KeyError, OSError, ValueError) as error:
                    print(f"Switch result report failed: {type(error).__name__}", flush=True)
    if changed:
        print(f"IX mode={config['mode']} active={active} decision={decision}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=Path("/etc/link-ix-failover.json"))
    parser.add_argument("--state", type=Path, default=Path("/var/lib/link-ix-failover/state.json"))
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", action="store_true", help="Validate the scoped routing transaction without applying it")
    action.add_argument("--return-primary", action="store_true", help="Manually return to the healthy primary")
    args = parser.parse_args()
    args.state.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with args.state.with_suffix(".lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        run(read_json(args.config), args.state, args.check, args.return_primary)


if __name__ == "__main__":
    main()
