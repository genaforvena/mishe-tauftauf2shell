#!/usr/bin/env python3
"""Slice __glXDisp_RenderLarge() verbatim from the two pinned glxcmds.c files."""
from pathlib import Path
import hashlib

BASE = Path(__file__).resolve().parent.parent
START = b"int\n__glXDisp_RenderLarge(__GLXclientState * cl, GLbyte * pc)\n"
END = b"\n/************************************************************************/\n"

for pin, out_name in (("21.1.24", "fn-vuln.inc"), ("21.1.25", "fn-fixed.inc")):
    src = (BASE / f"src-{pin}" / "glx" / "glxcmds.c").read_bytes()
    i = src.index(START)
    j = src.index(END, i)
    body = src[i:j]
    out = BASE / "harness" / out_name
    out.write_bytes(body)
    digest = hashlib.sha256(body).hexdigest()
    print(f"{out_name} {len(body)} bytes {body.count(bytes([10]))} lines "
          f"sha256={digest} pin={pin}")
