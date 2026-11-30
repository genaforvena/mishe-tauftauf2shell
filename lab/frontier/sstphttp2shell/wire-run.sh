#!/bin/sh
# Replays the crafted first HTTP response over real TLS on 127.0.0.1:8443
# into the REAL sstpc client. Arguments: LABEL VARIANT HEADERS VALUE_LEN
set -u
cd "$(dirname "$0")" || exit 2
LABEL=${1:-wire-vuln}; VARIANT=${2:-vuln}; HEADERS=${3:-9}; VLEN=${4:-128}
mkdir -p evidence work
PORT=8443

python3 wire-server.py work/wire-cert.pem work/wire-key.pem \
  "$PORT" "$HEADERS" "$VLEN" > "evidence/$LABEL-server.log" 2>&1 &
SRV=$!
trap 'kill "$SRV" 2>/dev/null || true; wait "$SRV" 2>/dev/null || true' EXIT
sleep 1

ASAN_OPTIONS=abort_on_error=0:detect_leaks=0 timeout 15 \
  "work/wire-$VARIANT/src/sstpc" \
  --nolaunchpppd --ca-cert work/wire-cert.pem --cert-warn \
  --priv-dir work/privdir --user tauf --password tauf \
  --log-stdout --log-level 7 --log-lineno \
  "localhost:$PORT" > "evidence/$LABEL.log" 2>&1
RC=$?
printf '%s\n' "$RC" > "evidence/$LABEL.rc"
kill "$SRV" 2>/dev/null || true
wait "$SRV" 2>/dev/null || true
trap - EXIT
echo "WIRE_RUN label=$LABEL variant=$VARIANT headers=$HEADERS value_len=$VLEN rc=$RC"
