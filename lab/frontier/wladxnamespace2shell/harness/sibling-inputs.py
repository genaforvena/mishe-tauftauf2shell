#!/usr/bin/env python3
"""Deterministic inputs for the analyze.c sibling copies (name / BANKS list)."""
from pathlib import Path

HDR = (
    ".MEMORYMAP\n"
    "DEFAULTSLOT 0\n"
    "SLOT 0 $0000 $4000\n"
    ".ENDME\n"
    ".ROMBANKSIZE $4000\n"
    ".ROMBANKS 2\n"
)

def name_src(n: int) -> str:
    return HDR + f'.SECTION "{"N" * n}" FREE\n.db $43\n.ENDS\n'

def banks_src(n: int) -> str:
    banks = "/".join(["0"] * n)
    return HDR + f'.SECTION "S" SEMISUPERFREE BANKS {banks}\n.db $43\n.ENDS\n'

p = Path(__file__).resolve().parent
inputs = {}
for n in (2044, 2047, 2048, 2100):
    inputs[f"name-{n}.s"] = name_src(n)
    inputs[f"linkfile-name-{n}"] = f"[objects]\nname-{n}.o\n"
for n in (1000, 1023, 1024, 1100):
    inputs[f"banks-{n}.s"] = banks_src(n)
    inputs[f"linkfile-banks-{n}"] = f"[objects]\nbanks-{n}.o\n"

for name, text in inputs.items():
    (p / name).write_text(text)
print("SIBLING_INPUTS_OK")
