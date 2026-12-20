#!/usr/bin/env python3
"""Minimal raw IPC client for lab tests (Task C4): speaks the daemon's own
wire format (mw/ipc.h) -- 2-byte big-endian version + 4-byte big-endian
body length + JSON body -- for commands steadipiectl does not expose
(pause/resume, site-visit, site-mismatches, create-history/unlock-history,
site-action, tz-status, etc.). Test-only; never shipped, never used against
the host's real daemon outside the lab.

Usage: ipc_client.py SOCKET_PATH '{"id":1,"cmd":"status"}'
Prints the JSON reply to stdout; exits 0 if a reply was read, 1 on any
socket/protocol error.
"""
import socket
import struct
import sys


def call(sock_path, body):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(sock_path)
    payload = body.encode("utf-8")
    s.sendall(struct.pack("!HI", 1, len(payload)) + payload)
    header = b""
    while len(header) < 6:
        chunk = s.recv(6 - len(header))
        if not chunk:
            raise ConnectionError("peer closed before the header")
        header += chunk
    _version, length = struct.unpack("!HI", header)
    data = b""
    while len(data) < length:
        chunk = s.recv(length - len(data))
        if not chunk:
            raise ConnectionError("peer closed mid-body")
        data += chunk
    s.close()
    return data.decode("utf-8", "replace")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: ipc_client.py SOCKET_PATH JSON_BODY", file=sys.stderr)
        sys.exit(2)
    try:
        print(call(sys.argv[1], sys.argv[2]))
    except Exception as exc:  # noqa: BLE001 - this is a test shim
        print(f"ipc_client error: {exc}", file=sys.stderr)
        sys.exit(1)
