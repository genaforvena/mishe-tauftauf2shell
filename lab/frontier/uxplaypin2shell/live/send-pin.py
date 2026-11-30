#!/usr/bin/env python3
"""Loopback-only client: POST a real binary plist to /pair-setup-pin."""
import plistlib
import socket
import sys

port = int(sys.argv[1])
n = int(sys.argv[2]) if len(sys.argv) > 2 else 128
fill = (sys.argv[3] if len(sys.argv) > 3 else "C").encode()

body = plistlib.dumps(
    {"pk": b"A" * 32, "proof": fill * n}, fmt=plistlib.FMT_BINARY
)
req = (
    "POST /pair-setup-pin HTTP/1.1\r\n"
    "Host: 127.0.0.1\r\n"
    "Content-Type: application/x-apple-binary-plist\r\n"
    f"Content-Length: {len(body)}\r\n"
    "CSeq: 1\r\n"
    "Connection: close\r\n\r\n"
).encode() + body
s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(req)
s.settimeout(5)
try:
    resp = s.recv(4096)
except Exception as exc:
    resp = repr(exc).encode()
print(f"sent {len(body)} plist bytes, proof_len={n}, reply={resp[:200]!r}")
s.close()
