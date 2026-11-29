#!/usr/bin/env python3
"""Extract tcpReceive()+receive() verbatim from each pinned NetHandler.cxx.

Start marker: RxStatus NetHandler::tcpReceive()
End marker:   void *NetHandler::getTcpBuffer()
No line numbers are hard-coded; the pinned bytes are authoritative.
"""
import hashlib
import pathlib

root = pathlib.Path(__file__).resolve().parents[1]
for tag, out in (("v2.4.30", "fn-vuln.inc"), ("v2.4.32", "fn-fixed.inc")):
    d = tag.lstrip("v")
    src = (root / "src" / ("bzflag-" + d) / "src" / "game" / "NetHandler.cxx").read_text()
    start = src.index("RxStatus NetHandler::tcpReceive()")
    end = src.index("void *NetHandler::getTcpBuffer()", start)
    block = src[start:end]
    (root / "harness" / out).write_text(block)
    print(out, "bytes=%d" % len(block), "sha256=%s" % hashlib.sha256(block.encode()).hexdigest()[:16])
