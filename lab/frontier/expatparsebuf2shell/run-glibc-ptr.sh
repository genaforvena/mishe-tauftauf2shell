#!/bin/bash
# Reproduce the stock-glibc neighbour negative for CVE-2026-77214.
set -euo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
cd "$D"
gcc -g -O2 -I vuln -I vuln/lib harness-glibc-ptr.c \
    vuln/lib/xmlparse.c vuln/lib/xmltok.c vuln/lib/xmlrole.c \
    vuln/lib/random_arc4random_buf.c -o harness-glibc-ptr
./harness-glibc-ptr 4096 8192 0
./harness-glibc-ptr 4096 8192 1
for cap in 1008 1024 2032 2048 4080 4096 8176; do
    ./harness-glibc-ptr "$cap" "$((cap * 2))" 1
done
