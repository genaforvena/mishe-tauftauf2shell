#!/usr/bin/env python3
"""One loopback-only TLS request to the pinned Net::Server PSGI harness."""
import socket
import ssl
import sys

port = int(sys.argv[1])
path = sys.argv[2] if len(sys.argv) > 2 else "/stream"
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
        tls.sendall(f"GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n".encode())
        chunks = []
        while True:
            data = tls.recv(65536)
            if not data:
                break
            chunks.append(data)
response = b"".join(chunks)
sys.stdout.buffer.write(response)
if b"x-frontier-stream: yes" not in response.lower():
    raise SystemExit("missing X-Frontier-Stream response header")
