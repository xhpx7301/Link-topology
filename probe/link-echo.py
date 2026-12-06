#!/usr/bin/env python3
"""
Ultra-lightweight dual-stack 1-Byte TCP Echo responder for IX / tunnel penetration probing.
Usage: python3 link-echo.py [port]  (default: 18707)
"""

from __future__ import annotations

import socket
import sys
import threading


def handle(conn: socket.socket) -> None:
    try:
        conn.settimeout(3.0)
        data = conn.recv(16)
        if data:
            conn.sendall(data[:1])
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18707
    sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    except OSError:
        pass
    sock.bind(("::", port))
    sock.listen(64)
    print(f"link-echo listening on *:{port}", flush=True)
    while True:
        conn, _ = sock.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
