#!/bin/sh
# Loopback-only GDB readback of the chosen bytes in the real client frame,
# immediately after sstp_http_get() returns at sstp-http.c:157.
set -u
cd "$(dirname "$0")" || exit 2
mkdir -p evidence work
python3 wire-server.py work/wire-cert.pem work/wire-key.pem 8443 9 128 \
  > evidence/gdb-wire-server.log 2>&1 &
SRV=$!
trap 'kill "$SRV" 2>/dev/null || true; wait "$SRV" 2>/dev/null || true' EXIT
sleep 1

gdb -q -batch \
  -ex 'set pagination off' \
  -ex "set environment LD_LIBRARY_PATH=$PWD/work/wire-vuln-plain/src/libsstp-api/.libs" \
  -ex 'break sstp-http.c:158' \
  -ex 'run' \
  -ex 'printf "GDB_FRAME code=%d array=%p sizeof_array=%d\n", code, (void*)array, (int)sizeof(array)' \
  -ex 'x/8bx (char*)array+1120' \
  -ex 'x/40bx (char*)array+1152' \
  -ex 'x/8bx (char*)array+1280' \
  -ex 'bt 4' \
  --args work/wire-vuln-plain/src/.libs/sstpc \
    --nolaunchpppd --ca-cert work/wire-cert.pem --cert-warn \
    --priv-dir work/privdir --user tauf --password tauf \
    --log-stdout --log-level 7 --log-lineno localhost:8443 \
  > evidence/gdb-readback.log 2>&1
RC=$?
kill "$SRV" 2>/dev/null || true
wait "$SRV" 2>/dev/null || true
trap - EXIT
echo "GDB_RUN rc=$RC"
