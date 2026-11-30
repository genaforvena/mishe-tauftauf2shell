#!/usr/bin/env python3
"""Inside the shared bwrap namespace: start the UNIX_SOCKET dlt-daemon and
send a crafted DLTv2 DUH registration message to its application socket
(/tmp/dlt). Args: binary config logpath msgtype length fill."""
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

binary, config, logpath, msgtype_s, length_s, fill_s = sys.argv[1:7]
msgtype = int(msgtype_s)
length = int(length_s)
fill = int(fill_s, 0)

apid, ctid = b"TAUF", b"CTX1"
header = b"DUH\x01" + struct.pack("=I", msgtype)
if msgtype == 2:  # REGISTER_APPLICATION
    body = bytes([len(apid)]) + apid + struct.pack("=iI", 1337, length)
else:             # REGISTER_CONTEXT (4)
    body = (bytes([len(apid)]) + apid + bytes([len(ctid)]) + ctid +
            struct.pack("=i", 0) + bytes([0, 0]) + struct.pack("=i", 1337) +
            struct.pack("=I", length))
desc = bytes([0x41]) * min(length, 256) + bytes([fill & 0xFF]) * max(0, length - 256)
payload = header + body + desc
Path(str(logpath) + ".bin").write_bytes(payload)
print("UNIXSOCK_PAYLOAD msgtype=%d bytes=%d desc_len=%d" % (msgtype, len(payload), length), flush=True)

log = open(logpath, "wb")
proc = subprocess.Popen([binary, "-c", config, "-x", "2", "-p", "18444"],
                        stdout=log, stderr=subprocess.STDOUT)
ready = False
deadline = time.monotonic() + 5
while time.monotonic() < deadline:
    text = Path(logpath).read_text(errors="replace")
    if "Listening on ip 127.0.0.1" in text:
        ready = True
        break
    if proc.poll() is not None:
        break
    time.sleep(0.05)
print("UNIXSOCK ready=%s pre_rc=%s" % (ready, proc.poll()), flush=True)

if ready:
    deadline2 = time.monotonic() + 5
    while not os.path.exists("/tmp/dlt") and time.monotonic() < deadline2:
        time.sleep(0.05)
    exists = os.path.exists("/tmp/dlt")
    print("UNIXSOCK app_socket_exists=%s" % exists, flush=True)
    if exists:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect("/tmp/dlt")
        sent = s.send(payload)
        s.close()
        print("UNIXSOCK wire_sent=%d" % sent, flush=True)

try:
    rc = proc.wait(timeout=3)
except subprocess.TimeoutExpired:
    proc.kill()
    proc.wait()
    rc = proc.returncode
log.close()
print("UNIXSOCK daemon_rc=%s" % rc, flush=True)

text = Path(logpath).read_text(errors="replace")
for line in text.splitlines():
    if any(t in line for t in ("Listening on ip", "DLT protocol version",
                               "ERROR: AddressSanitizer", "WRITE of size",
                               "SUMMARY: AddressSanitizer", "exceeds limit",
                               "ApplicationID", "Context", "registered for PID",
                               "Unable to get", "New connection to application",
                               "dlt_daemon_process_user_message")):
        print(line, flush=True)
