#!/usr/bin/env python3
"""Unauthenticated loopback MPD client: add an audio/L24 URL and play it."""
import argparse
import socket
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=16600)
    ap.add_argument("--url", default="http://127.0.0.1:18444/stream")
    args = ap.parse_args()

    with socket.create_connection(("127.0.0.1", args.port), timeout=5) as s:
        s.settimeout(2)
        time.sleep(0.2)
        print("GREETING", repr(s.recv(4096)))
        s.sendall(b"clear\n")
        time.sleep(0.2)
        print("CLEAR", repr(s.recv(4096)))
        s.sendall(f'add "{args.url}"\n'.encode())
        time.sleep(0.5)
        print("ADD", repr(s.recv(4096)))
        s.sendall(b"play 0\n")
        time.sleep(2)
        try:
            print("PLAY", repr(s.recv(4096)))
        except socket.timeout:
            print("PLAY", "<timeout>")


if __name__ == "__main__":
    main()
