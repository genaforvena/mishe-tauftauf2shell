#!/usr/bin/env python3
"""Run one real dlt-daemon IPC case with private /tmp and loopback-only TCP."""
import argparse
import os
from pathlib import Path
import signal
import subprocess
import time

parser = argparse.ArgumentParser()
parser.add_argument("binary")
parser.add_argument("name")
parser.add_argument("--length", type=int, default=512)
parser.add_argument("--fill", type=lambda x: int(x, 0), default=0x44)
parser.add_argument("--port", type=int, default=18444)
parser.add_argument("--settle", type=float, default=1.0)
args = parser.parse_args()

root = Path(__file__).resolve().parent
run = root / "run"
evidence = root / "evidence"
case_dir = run / args.name
run.mkdir(exist_ok=True)
evidence.mkdir(exist_ok=True)
case_dir.mkdir(exist_ok=True)
for stale in (case_dir / "dlt", run / "dlt-ctrl.sock"):
    try:
        stale.unlink()
    except FileNotFoundError:
        pass

binary = Path(args.binary).resolve()
log_path = evidence / f"{args.name}.out"
send_path = evidence / f"{args.name}.send.out"
payload_path = evidence / f"{args.name}.bin"
inner = [str(binary), "-c", str(root / "dlt.conf"), "-t", str(case_dir),
         "-x", "2", "-p", str(args.port)]
command = ["bwrap", "--die-with-parent", "--ro-bind", "/", "/",
           "--dev-bind", "/dev", "/dev",
           "--proc", "/proc", "--tmpfs", "/tmp", "--bind", str(run), str(run),
           "--"] + inner
env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:symbolize=1")

with log_path.open("wb") as log:
    proc = subprocess.Popen(command, cwd=root, stdout=log, stderr=subprocess.STDOUT,
                            env=env, start_new_session=True)
    ready = False
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        text = log_path.read_text(errors="replace")
        if "Listening on ip 127.0.0.1" in text:
            ready = True
            break
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    print(f"CASE {args.name} pid={proc.pid} ready={ready} pre_rc={proc.poll()}")
    if ready:
        send = subprocess.run(
            ["python3", str(root / "sendwire.py"), str(case_dir / "dlt"),
             str(payload_path), "--length", str(args.length), "--fill", str(args.fill)],
            text=True, capture_output=True, timeout=5)
        send_path.write_text(send.stdout + send.stderr)
        print(send.stdout, end="")
        if send.returncode:
            print(send.stderr, end="")
    try:
        proc.wait(timeout=args.settle)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait(timeout=3)
    print(f"CASE {args.name} rc={proc.returncode}")

text = log_path.read_text(errors="replace")
for line in text.splitlines():
    if any(token in line for token in ("Listening on ip", "DLT protocol version",
                                       "ERROR: AddressSanitizer", "WRITE of size",
                                       "SUMMARY: AddressSanitizer", "exceeds limit",
                                       "registered for PID", "Unable to get")):
        print(line)
if not ready:
    raise SystemExit("daemon did not reach loopback listener")
if not send_path.exists():
    raise SystemExit("payload was not sent")
