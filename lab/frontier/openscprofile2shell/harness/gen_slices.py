#!/usr/bin/env python3
"""Extract byte-identical OpenSC functions/struct into replayable slices."""
from pathlib import Path
import hashlib

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
OUT = ROOT / "harness"
VULN = SRC / "opensc-0.26.0/src/pkcs15init/profile.c"
FIXED = SRC / "OpenSC-0358817ec74aeca654f83e7709c7720b14c5db59/src/pkcs15init/profile.c"
HEX = SRC / "opensc-0.26.0/src/libopensc/sc.c"
HEADER = SRC / "opensc-0.26.0/src/pkcs15init/profile.h"


def block(text: str, marker: str) -> str:
    start = text.index(marker)
    brace = text.index("{", start)
    depth = 0
    for pos in range(brace, len(text)):
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
            if depth == 0:
                return text[start:pos + 1] + "\n"
    raise ValueError(f"unterminated block: {marker}")


slices = {
    "slice_vuln.inc": block(VULN.read_text(), "static int\ndo_key_value"),
    "slice_fixed.inc": block(FIXED.read_text(), "static int\ndo_key_value"),
    "hex.inc": block(HEX.read_text(), "int sc_hex_to_bin"),
    "struct.inc": block(HEADER.read_text(), "struct auth_info").rstrip("\n") + ";\n",
}
for name, data in slices.items():
    path = OUT / name
    path.write_text(data)
    print(f"{name} {len(data)} {hashlib.sha256(data.encode()).hexdigest()}")
