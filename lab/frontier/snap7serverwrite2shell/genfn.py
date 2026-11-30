#!/usr/bin/env python3
"""Build-time extractor for the VERBATIM vulnerable function.

Every emitted source line of PerformFunctionWrite() comes byte-for-byte from
s7_server.cpp.pinned (the pinned upstream blob), except the two DERIVED clamp
lines in the fixed control, which are copied verbatim from the sibling
PerformFunctionRead() at pinned lines 516-517. A #line directive maps the
emitted code back to the pinned file/line so ASan frames are source-bound.

No network and no editing of the pinned blob: this script only reads it.
"""
import difflib
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent
SRC = ROOT / "s7_server.cpp.pinned"
OUT = ROOT / "work"
OUT.mkdir(exist_ok=True)

lines = SRC.read_text().splitlines(keepends=True)


def find(pred, start=0):
    for i in range(start, len(lines)):
        if pred(lines[i]):
            return i
    raise SystemExit("pinned source marker not found")


fn_start = find(lambda s: s.startswith("bool TS7Worker::PerformFunctionWrite()"))
fn_end = find(lambda s: s == "}\n", fn_start)
fn = lines[fn_start : fn_end + 1]                       # pinned lines 715..777
assert len(fn) == 63, len(fn)

read_clamp_start = find(lambda s: "if (ReqParams->ItemsCount>MaxVars)" in s)
clamp = lines[read_clamp_start : read_clamp_start + 2]  # pinned lines 516..517
assert "ReqParams->ItemsCount=MaxVars;" in clamp[1]

# Verbatim vulnerable translation unit.
vuln = ['#line %d "src/core/s7_server.cpp"\n' % (fn_start + 1)] + fn
(OUT / "vuln-fn.inc").write_text("".join(vuln))

# DERIVED fixed control: insert the sibling read-handler clamp just before
# ItemsCount is taken from the wire, then restore the original line mapping.
idx = find(lambda s: "ItemsCount=ReqParams->ItemsCount;" in s, fn_start)
derived = (
    ['#line %d "src/core/s7_server.cpp"\n' % (fn_start + 1)]
    + fn[: idx - fn_start]
    + ["// DERIVED (not vendor): sibling read-handler clamp, pinned :516-517\n"]
    + clamp
    + ['#line %d "src/core/s7_server.cpp"\n' % (idx + 1)]
    + fn[idx - fn_start :]
)
(OUT / "fixed-fn.inc").write_text("".join(derived))

patch = "".join(
    difflib.unified_diff(
        vuln,
        derived,
        fromfile="a/src/core/s7_server.cpp (pinned verbatim function)",
        tofile="b/src/core/s7_server.cpp (DERIVED clamp control)",
        n=3,
    )
)
(OUT / "derived-clamp.patch").write_text(patch)

print(
    "GEN_OK function_lines=%d:%d clamp_lines=%d:%d derived_lines=%d"
    % (fn_start + 1, fn_end + 1, read_clamp_start + 1, read_clamp_start + 2, len(derived))
)
