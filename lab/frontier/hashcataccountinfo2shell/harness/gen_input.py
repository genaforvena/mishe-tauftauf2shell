#!/usr/bin/env python3
"""Generate deterministic Kerberos hash lines for the pinned parser harness."""
import hashlib
import sys
from pathlib import Path

CHECKSUM = "b548e10f5694ae018d7ad63c257af7dc"
EDATA2 = ("35e8e45658860bc31a859b41a08989265f4ef8afd75652ab4d7a30ef151bf6350d879ae189a8cb769e" * 2)[:64]


def make_line(body_len):
    body = "".join("ABCD"[i % 4] for i in range(body_len))
    return "$krb5tgs$23$*" + body + "*$" + CHECKSUM + "$" + EDATA2


def main():
    outdir = Path(sys.argv[1])
    for name, length in (("attack", 3000), ("boundary", 2045), ("safe", 100)):
        line = make_line(length)
        path = outdir / (name + ".hash")
        path.write_text(line + "\n")
        print("INPUT %s body=%d account_info_len=%d line_len=%d sha256=%s" % (
            name, length, length + 3, len(line),
            hashlib.sha256(line.encode()).hexdigest()))


if __name__ == "__main__":
    main()
