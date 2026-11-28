#!/usr/bin/env python3
"""Recreate W3's fd-2-only parser instrumentation from clean BABEL_4_8_0.

Usage: python3 harness/instrument-w3.py EXT_TREE
  EXT_TREE is a copy of the Babelfish extensions tree (e.g. src/ext-4.8-w3).
  It must contain contrib/babelfishpg_tds/src/backend/tds/tdslogin.c from tag
  BABEL_4_8_0. The script refuses any other input and refuses to write unless
  the result matches the byte-exact hash of the instrumented file used for
  the W3 evidence. Re-running on the instrumented file is a no-op.

No palloc, no allocation-order change; the only edits are a static dump
helper and two calls around the existing TdsGetbytes copy loop.
"""
import hashlib
import sys
from pathlib import Path

CLEAN_SHA256 = "eff24f8e517d73eb6025a93602cd5e1910ae8fb59d3d6c0f3980dd96686961f9"
W3_SHA256 = "d5c43451022b53edf0e99454fcc323fbccfcd013e4def1f4bd4e935b11efdc22"
REL = Path("contrib/babelfishpg_tds/src/backend/tds/tdslogin.c")

PREFIX = "}\n\n\n"
SUFFIX = "static int\nParsePreLoginRequest()\n"
ANCHOR = PREFIX + SUFFIX

BLOCK = (
    "/* W3 lab-only instrumentation: fd-2 writes only, no palloc, no allocation\n"
    " * order change. Reports the real option chain and bytes past the 1024-byte\n"
    " * StringInfo immediately after TdsGetbytes returns. */\n"
    "static void\n"
    "W3DumpOption(const char *tag, PreLoginOption *o, size_t copied)\n"
    "{\n"
    "\tchar\t\tbuf[256];\n"
    "\tint\t\t\tn;\n"
    "\tint\t\t\ti;\n"
    "\n"
    "\tn = snprintf(buf, sizeof(buf),\n"
    "\t\t\t\t \"W3 %s opt=%p data=%p len=%u maxlen=%d next=%p delta_next=%ld\\n\",\n"
    "\t\t\t\t tag, (void *) o, (void *) o->val.data, (unsigned) o->length,\n"
    "\t\t\t\t o->val.maxlen, (void *) o->next,\n"
    "\t\t\t\t o->next ? (long) ((char *) o->next - (char *) o->val.data) : -1L);\n"
    "\tif (n > 0) write(2, buf, n);\n"
    "\tif (o->next)\n"
    "\t{\n"
    "\t\tn = snprintf(buf, sizeof(buf),\n"
    "\t\t\t\t\t \"W3 %s next_valdata=%p next_len=%u next_next=%p\\n\",\n"
    "\t\t\t\t\t tag, (void *) o->next->val.data,\n"
    "\t\t\t\t\t (unsigned) o->next->length, (void *) o->next->next);\n"
    "\t\tif (n > 0) write(2, buf, n);\n"
    "\t}\n"
    "\tif (copied > 1024)\n"
    "\t{\n"
    "\t\tsize_t\t\tlimit = copied < 1104 ? copied : 1104;\n"
    "\n"
    "\t\tn = snprintf(buf, sizeof(buf), \"W3 %s OOB[1024..%zu]:\", tag, limit);\n"
    "\t\tif (n > 0) write(2, buf, n);\n"
    "\t\tfor (i = 1024; i < (int) limit; i++)\n"
    "\t\t{\n"
    "\t\t\tif ((i - 1024) % 16 == 0)\n"
    "\t\t\t{\n"
    "\t\t\t\tn = snprintf(buf, sizeof(buf), \"\\n  +%d \", i);\n"
    "\t\t\t\tif (n > 0) write(2, buf, n);\n"
    "\t\t\t}\n"
    "\t\t\tn = snprintf(buf, sizeof(buf), \"%02x\",\n"
    "\t\t\t\t\t\t (unsigned char) o->val.data[i]);\n"
    "\t\t\tif (n > 0) write(2, buf, n);\n"
    "\t\t}\n"
    "\t\tn = snprintf(buf, sizeof(buf), \"\\n\");\n"
    "\t\tif (n > 0) write(2, buf, n);\n"
    "\t}\n"
    "}\n"
)

OLD_LOOP = (
    "\tprev = TdsPreLoginRequest;\n"
    "\twhile (prev->next != NULL)\n"
    "\t{\n"
    "\t\tif (TdsGetbytes(prev->val.data, prev->length))\n"
    "\t\t\treturn STATUS_ERROR;\n"
    "\t\tprev = prev->next;\n"
    "\t}\n"
)

NEW_LOOP = (
    "\tprev = TdsPreLoginRequest;\n"
    "\twhile (prev->next != NULL)\n"
    "\t{\n"
    "\t\tW3DumpOption(\"before_copy\", prev, 0);\n"
    "\t\tif (TdsGetbytes(prev->val.data, prev->length))\n"
    "\t\t\treturn STATUS_ERROR;\n"
    "\t\tW3DumpOption(\"after_copy\", prev, prev->length);\n"
    "\t\tprev = prev->next;\n"
    "\t}\n"
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: instrument-w3.py EXT_TREE")
    path = Path(sys.argv[1]) / REL
    if not path.is_file():
        sys.exit(f"missing {path}")
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest == W3_SHA256:
        print(f"ALREADY_INSTRUMENTED {path} sha256={digest}")
        return
    if digest != CLEAN_SHA256:
        sys.exit(f"refusing unexpected tdslogin.c sha256={digest} at {path}")
    text = data.decode("utf-8")
    if text.count(ANCHOR) != 1:
        sys.exit("expected exactly one ParsePreLoginRequest anchor")
    if text.count(OLD_LOOP) != 1:
        sys.exit("expected exactly one TdsGetbytes copy loop")
    text = text.replace(ANCHOR, PREFIX + BLOCK + "\n" + SUFFIX, 1)
    text = text.replace(OLD_LOOP, NEW_LOOP, 1)
    out = text.encode("utf-8")
    got = hashlib.sha256(out).hexdigest()
    if got != W3_SHA256:
        sys.exit(f"instrumented sha256={got}, expected {W3_SHA256}; nothing written")
    path.write_bytes(out)
    print(f"W3_INSTRUMENTED {path} sha256={got}")


if __name__ == "__main__":
    main()
