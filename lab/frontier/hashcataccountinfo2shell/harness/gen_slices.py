#!/usr/bin/env python3
"""Extract verbatim upstream functions into .inc files used by driver.c.

The pinned source files live in ../src and are hashed in ../src/PINS.sha256.
Only whole functions are copied; the shim in shim.h supplies local types.
"""
from pathlib import Path
import hashlib
import re

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "src"


def extract(text, symbol):
    match = re.search(r"(?m)^(?:static\s+)?[A-Za-z_][^;{}]*\b" + re.escape(symbol) + r"\s*\(", text)
    if match is None:
        raise SystemExit("symbol not found: " + symbol)
    brace = text.find("{", match.end())
    if brace < 0:
        raise SystemExit("no body: " + symbol)
    depth = 0
    for index in range(brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[match.start():index + 1]
    raise SystemExit("unbalanced body: " + symbol)


def slice_for(source, symbols):
    text = source.read_text()
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    parts = ["/* verbatim from %s sha256 %s */\n" % (source.name, digest)]
    for symbol in symbols:
        parts.append(extract(text, symbol) + "\n\n")
    return "".join(parts)


def main():
    vulnerable = SRC / "module_13100-v712.c"
    fixed = SRC / "module_13100-v800.c"
    shared = SRC / "shared-v712.c"
    convert = SRC / "convert-v712.c"
    bitops = SRC / "bitops-v712.c"

    (HERE / "slice_vuln.inc").write_text(slice_for(
        vulnerable, ["module_hash_decode"]))
    (HERE / "slice_fixed.inc").write_text(slice_for(
        fixed, ["module_hash_decode"]))

    struct_text = vulnerable.read_text()
    begin = struct_text.index("typedef struct krb5tgs")
    end = struct_text.index("} krb5tgs_t;", begin) + len("} krb5tgs_t;")
    signature = 'static const char *SIGNATURE_KRB5TGS = "$krb5tgs$";'
    assert signature in struct_text
    (HERE / "struct.inc").write_text(
        "/* verbatim struct and signature from module_13100-v712.c */\n"
        + struct_text[begin:end] + "\n" + signature + "\n")

    (HERE / "tokenizer.inc").write_text(slice_for(
        shared, ["hc_strchr_next", "input_tokenizer"]))
    (HERE / "convert.inc").write_text(slice_for(
        convert, ["is_valid_hex_char", "is_valid_hex_string",
                  "is_valid_digit_char", "is_valid_digit_string",
                  "hex_convert", "hex_to_u32"]))
    (HERE / "bitops.inc").write_text(slice_for(bitops, ["byte_swap_32"]))

    # Re-extraction must reproduce the committed files byte for byte.
    for name, content in [
        ("slice_vuln.inc", slice_for(vulnerable, ["module_hash_decode"])),
        ("slice_fixed.inc", slice_for(fixed, ["module_hash_decode"])),
    ]:
        assert (HERE / name).read_text() == content, name
    print("SLICES_VERBATIM vulnerable=%s fixed=%s" % (
        hashlib.sha256((HERE / "slice_vuln.inc").read_bytes()).hexdigest()[:16],
        hashlib.sha256((HERE / "slice_fixed.inc").read_bytes()).hexdigest()[:16]))


if __name__ == "__main__":
    main()
