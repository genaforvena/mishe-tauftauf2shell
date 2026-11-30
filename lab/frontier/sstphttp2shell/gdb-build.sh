#!/bin/sh
# Non-ASan REAL client for GDB chosen-byte readback in the live caller frame.
set -e
cd "$(dirname "$0")"
mkdir -p work evidence
D=work/wire-vuln-plain
rm -rf "$D"; mkdir -p "$D"
tar -xzf sstp-client-1.0.20-dd243124.tar.gz -C "$D"
(cd "$D" && autoreconf -fi > ../../evidence/gdb-autoreconf.log 2>&1
 ./configure --disable-ppp-plugin --prefix="$PWD/../inst-plain" \
   CFLAGS='-g -O0 -fno-omit-frame-pointer' \
   > ../../evidence/gdb-configure.log 2>&1
 make -j4 > ../../evidence/gdb-make.log 2>&1)
test -x "$D/src/sstpc"
echo "GDB_BUILD_OK client=work/wire-vuln-plain/src/sstpc"
