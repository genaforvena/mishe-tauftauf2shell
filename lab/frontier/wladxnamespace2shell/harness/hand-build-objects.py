#!/usr/bin/env python3
"""Extend assembler-produced fields past the assembler's token cap.

These objects are hand-built from real assembler output by inserting bytes into
the section name / BANKS string. They are not produced by the pinned assembler;
they exist only to test whether the linker's sibling copies are bounded.
"""
from pathlib import Path

p = Path(__file__).resolve().parent

# Long-name object: 2047 'N' bytes at a known offset, followed by status byte.
src = (p / "name-2047.o").read_bytes()
needle = b"N" * 2047
off = src.index(needle)
hand = src[: off + len(needle)] + b"N" * 60 + src[off + len(needle) :]
(p / "hand-name-2107.o").write_bytes(hand)

# Long-BANKS object: the list is a run of '0' and '/' bytes.
src = (p / "banks-1023.o").read_bytes()
start = src.index(b"0/0/0/0/")
end = start
while end < len(src) and src[end] in b"0123456789/":
    end += 1
assert src[end] == 0, (end, src[end : end + 8])
hand = src[:end] + b"/0" * 80 + src[end:]
(p / "hand-banks-1103.o").write_bytes(hand)


# Equivalent objects in the v10.8 ("WLAo") format for the fixed-binary control.
src = (p / "name-2047-fixed.o").read_bytes()
off = src.index(b"N" * 2047)
hand = src[: off + 2047] + b"N" * 60 + src[off + 2047 :]
(p / "hand-name-2107-fixed.o").write_bytes(hand)

src = (p / "banks-1023-fixed.o").read_bytes()
start = src.index(b"0/0/0/0/")
end = start
while end < len(src) and src[end] in b"0123456789/":
    end += 1
assert src[end] == 0, (end, src[end : end + 8])
hand = src[:end] + b"/0" * 80 + src[end:]
(p / "hand-banks-1103-fixed.o").write_bytes(hand)

for name in ("hand-name-2107-fixed", "hand-banks-1103-fixed"):
    (p / f"linkfile-{name}").write_text(f"[objects]\n{name}.o\n")
for name, obj in (("hand-name-2107", "hand-name-2107.o"), ("hand-banks-1103", "hand-banks-1103.o")):
    (p / f"linkfile-{name}").write_text(f"[objects]\n{obj}\n")
print("HAND_BUILD_OK (v10.7 and v10.8 formats)")
