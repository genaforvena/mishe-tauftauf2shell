#!/usr/bin/env python3
"""Loopback-only fake SSTP TLS server. Sends the crafted first HTTP response.

No external addresses: binds 127.0.0.1 only. Usage:
  wire-server.py CERT KEY PORT HEADERS VALUE_LEN
"""
import socket
import ssl
import sys
import time

cert, key, port, headers, vallen = (
    sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
)


def valchar(i, j):
    return bytes([65 + ((0x11 + i * 17 + j) % 26)])


resp = b"SSTP/1.1 200 OK\r\n"
for i in range(headers):
    resp += b"H%02d: %s\r\n" % (i, b"".join(valchar(i, j) for j in range(vallen)))
resp += b"\r\n"

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(4)
print("wire_srv_ready bind=127.0.0.1 port=%d resp_bytes=%d headers=%d value_len=%d"
      % (port, len(resp), headers, vallen), flush=True)
conn, addr = srv.accept()
print("wire_srv_accept from=%s:%d" % (addr[0], addr[1]), flush=True)
with ctx.wrap_socket(conn, server_side=True) as tls:
    req = tls.recv(8192)
    print("wire_srv_req bytes=%d first=%r" % (len(req), req[:48]), flush=True)
    tls.sendall(resp)
    print("wire_srv_sent bytes=%d" % len(resp), flush=True)
    time.sleep(2)
srv.close()
