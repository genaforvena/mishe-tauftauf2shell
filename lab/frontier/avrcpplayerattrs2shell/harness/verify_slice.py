#!/usr/bin/env python3
"""Prove the harness slices are byte-for-byte the pinned upstream functions."""
from pathlib import Path

ROOT = Path(__file__).parent
START = "static void avrcp_get_current_player_value("
END = "static void avrcp_list_player_attributes("


def extract(text):
    i = text.index(START)
    j = text.find(END, i)
    if j < 0:
        j = len(text)
    return text[i:j].strip()


def slice_text(name):
    text = (ROOT / name).read_text()
    return extract(text).strip()

def check(label, source, slice_name):
    upstream = extract((ROOT / ".." / "src" / source).read_text()).replace(
        "AVRCP_ATTRIBUTE_ILEGAL", "AVRCP_ATTRIBUTE_ILLEGAL")
    local = slice_text(slice_name)
    # v5.87 spells the illegal-attribute macro ILEGAL; the fix-commit tree
    # spells it ILLEGAL. Only this spelling is normalized.
    local = local.replace("AVRCP_ATTRIBUTE_ILEGAL", "AVRCP_ATTRIBUTE_ILLEGAL")
    if upstream == local:
        print(f"SLICE_VERBATIM {label} bytes={len(local)}")
        return True
    print(f"SLICE_MISMATCH {label}")
    return False


ok = check("VULN-v5.87", "avrcp-v587.c", "slice_vuln.inc")
ok &= check("FIXED-b21c216d", "avrcp-fixcommit.c", "slice_fixed.inc")
raise SystemExit(0 if ok else 1)
