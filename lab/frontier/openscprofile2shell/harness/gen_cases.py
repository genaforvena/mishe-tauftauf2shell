#!/usr/bin/env python3
"""Generate deterministic OpenSC profile parser cases."""
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CASES = ROOT / "cases"
CASES.mkdir(exist_ok=True)


def pattern(length: int) -> str:
    return "".join(chr(ord("A") + (i % 26)) for i in range(length))


def write_profile(name: str, value: str) -> None:
    text = 'cardinfo {\n    key CHV1 {\n        value = "' + value + '";\n    }\n}\n'
    (CASES / name).write_text(text, encoding="ascii")


def write_key(name: str, value: str) -> None:
    (CASES / name).write_text(value + "\n", encoding="ascii")


for length in (0, 1, 31, 32, 33, 64, 200):
    value = "=" + pattern(length)
    write_profile(f"literal{length}.profile", value)
    write_key(f"literal{length}.key", value)
write_profile("hex32.profile", "00" * 32)
write_profile("hex33-invalid.profile", "00" * 33)
write_key("hex32.key", "00" * 32)
write_key("hex33-invalid.key", "00" * 33)
