#!/usr/bin/env python3
"""Send the pinned 4098-byte attack body to the lab harness on loopback only."""
import socket
import sys

if len(sys.argv) != 4:
    raise SystemExit("usage: sendwire.py HOST PORT PAYLOAD")
host, port, path = sys.argv[1], int(sys.argv[2]), sys.argv[3]
if host != "127.0.0.1":
    raise SystemExit("loopback only")
with open(path, "rb") as f:
    body = f.read()
assert len(body) == 4098, len(body)
with socket.create_connection((host, port), timeout=5) as s:
    s.sendall(body)
print("WIRE_SENT 4098 bytes")
