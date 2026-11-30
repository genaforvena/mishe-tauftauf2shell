#!/usr/bin/env python3
"""Throwaway: drive one crafted DUH registration over the local UNIX-socket
APP_MSG transport in a shared bwrap namespace. Args: name msgtype length."""
import argparse
import os
import subprocess
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("name")
ap.add_argument("--msgtype", type=int, default=2)
ap.add_argument("--length", type=int, default=512)
ap.add_argument("--fill", type=lambda x: int(x, 0), default=0x44)
args = ap.parse_args()

root = Path(__file__).resolve().parent
run = root / "run"
evidence = root / "evidence"
run.mkdir(exist_ok=True)
evidence.mkdir(exist_ok=True)
binary = root / "build-vuln-unixsock-asan/src/daemon/dlt-daemon"
log = evidence / (args.name + ".out")

cmd = ["bwrap", "--die-with-parent", "--ro-bind", "/", "/",
       "--dev-bind", "/dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
       "--bind", str(run), str(run), "--bind", str(evidence), str(evidence),
       "--", "python3", "-u", str(root / "unixsock_inside.py"),
       str(binary), str(root / "dlt.conf"), str(log),
       str(args.msgtype), str(args.length), hex(args.fill)]
env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:symbolize=1")
p = subprocess.run(cmd, cwd=root, text=True, capture_output=True, timeout=40, env=env)
console = p.stdout + p.stderr
(evidence / (args.name + ".console")).write_text(console)
print(console, end="")
print("UNIXSOCK_PROBE rc=%d" % p.returncode)
