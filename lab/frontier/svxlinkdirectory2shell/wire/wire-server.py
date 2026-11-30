#!/usr/bin/env python3
"""Loopback-only fake EchoLink directory server for the wire experiment."""
import pathlib
import socket
import sys
import time

port_file, log_file, length, fill = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
length = min(max(length, 0), 4096)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
port = srv.getsockname()[1]
srv.listen(1)
srv.settimeout(30)
pathlib.Path(port_file).write_text(str(port))
conn, addr = srv.accept()
conn.settimeout(10)
request = conn.recv(4096)
reply = "".join([
    "@@@\n", "1\n", "TEST-1\n", fill * length + "\n",
    "12345\n", "1.2.3.4\n", "+++\n",
]).encode()
conn.sendall(reply)
time.sleep(0.2)
conn.close()
srv.close()
pathlib.Path(log_file).write_text(
    f"bind=127.0.0.1:{port} peer={addr[0]}:{addr[1]}\n"
    + f"request={request!r}\n"
    + f"reply_bytes={len(reply)} desc_len={length} fill={fill!r}\n"
)
