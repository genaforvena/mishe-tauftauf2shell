#!/usr/bin/env python3
"""Loopback-only fake S7 endpoint for the real libnodave client path."""
import socket
import sys
import time

port = int(sys.argv[1])
pattern = sys.argv[2] if len(sys.argv) > 2 else "position"
length = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x2000
override = sys.argv[4] if len(sys.argv) > 4 else ""
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(1)
print("SERVER_READY %d" % port, flush=True)
conn, addr = srv.accept()
print("SERVER_ACCEPT %s:%d" % addr, flush=True)
initial = conn.recv(4096)
print("SERVER_GOT %d" % len(initial), flush=True)
time.sleep(0.15)
# TPKT header: version 3, chosen length.
header = bytes([0x03, 0x00, length >> 8, length & 0xFF])
if pattern == "position":
    # Payload byte i lands at msgIn[4+i]; value (i+1)&0xff encodes position.
    payload = bytearray((i + 1) & 0xFF for i in range(length - 4))
else:
    payload = bytearray([int(pattern, 0) & 0xFF]) * (length - 4)
if override:
    off, hexdata = override.split(":", 1)
    data = bytes.fromhex(hexdata)
    payload[int(off, 0):int(off, 0) + len(data)] = data
    print("SERVER_OVERRIDE off=%s bytes=%s" % (off, hexdata), flush=True)
payload = bytes(payload)
sent = conn.send(header + payload)
print("SERVER_SENT %d" % sent, flush=True)
time.sleep(1.0)
conn.close()
srv.close()
