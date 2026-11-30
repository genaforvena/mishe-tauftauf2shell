#!/usr/bin/env python3
"""Build-time extractor for the VERBATIM sstp_http_get() function.

Every emitted source line comes byte-for-byte from a pinned upstream blob
(sstp-buff.c.pinned-vuln at 1.0.20 / sstp-buff.c.pinned-fixed at the fix
commit).  A #line directive maps emitted code back to src/sstp-buff.c so
ASan frames are source-bound.  No network and no editing of pinned blobs.
"""
import hashlib
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent
OUT = ROOT / "work"
OUT.mkdir(exist_ok=True)


def extract(name):
    blob = ROOT / name
    raw = blob.read_bytes()
    lines = raw.decode().splitlines(keepends=True)
    start = next(i for i, s in enumerate(lines) if s.startswith("status_t sstp_http_get("))
    end = next(i for i in range(start, len(lines)) if lines[i] == "}\n")
    body = lines[start : end + 1]
    (OUT / (name + ".inc")).write_text(
        '#line %d "src/sstp-buff.c"\n' % (start + 1) + "".join(body)
    )
    return raw, start + 1, end + 1, len(body)


vraw, vs, ve, vn = extract("sstp-buff.c.pinned-vuln")
fraw, fs, fe, fn = extract("sstp-buff.c.pinned-fixed")
print("GEN_OK vuln_lines=%d:%d fixed_lines=%d:%d vuln_sha256=%s fixed_sha256=%s"
      % (vs, ve, fs, fe,
         hashlib.sha256(vraw).hexdigest(), hashlib.sha256(fraw).hexdigest()))
