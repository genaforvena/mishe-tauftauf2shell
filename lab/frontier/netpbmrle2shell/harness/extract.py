#!/usr/bin/env python3
"""Slice the verbatim RLE functions out of the two pinned sgitopnm.c files.

Start marker is readTable(); end marker is imageToPnm().  No line numbers are
used, so the hashes attest to the exact pinned bytes actually compiled.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
START = "static TabEntry *\nreadTable("
END = "static void\nimageToPnm("


def slice_functions(src: Path, dest: Path) -> None:
    text = src.read_text()
    i = text.index(START)
    j = text.index(END, i)
    body = text[i:j]
    dest.write_text(body)
    print(f"{dest.name}: {len(body)} bytes, {body.count(chr(10))} lines")


slice_functions(ROOT / "pins/sgitopnm-r5316.c", ROOT / "harness/fn-vuln.inc")
slice_functions(ROOT / "pins/sgitopnm-r5317.c", ROOT / "harness/fn-fixed.inc")
