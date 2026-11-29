#!/bin/bash
# Live loopback Xvfb replay: pinned vulnerable 21.1.24 and fixed 21.1.25
# binaries built with ASan, driven by upstream pyxtest wire request builders.
set -u
cd "$(dirname "$0")" || exit 2
E=../evidence
mkdir -p "$E"
P=0; F=0
check() {
  local name="$1" file="$2"; shift 2; local ok=1 s
  for s in "$@"; do
    grep -Fq -- "$s" "$file" || { echo "FAIL $name: missing [$s]"; ok=0; }
  done
  if [ "$ok" -eq 1 ]; then echo "PASS $name"; P=$((P+1)); else F=$((F+1)); fi
}
no_asan() { grep -q 'AddressSanitizer' "$1" && echo "FAIL $1 has ASan" && F=$((F+1)) || { echo "PASS $1 clean"; P=$((P+1)); }; }
run_case() { # label, build dir, port, mode
  local label="$1" bin="$2" port="$3" mode="$4" disp=$(( $3 - 6000 )) pid
  ( ASAN_OPTIONS=detect_leaks=0 "$bin/Xvfb" :$disp -listen tcp -port "$port" \
      -ac -screen 0 640x480x24 -nolisten unix > "$E/real-$label-server.log" 2>&1 ) &
  pid=$!
  sleep 2
  python3 realwire.py 127.0.0.1 "$port" "$mode" > "$E/real-$label-client.log" 2>&1
  sleep 0.5
  kill $pid 2>/dev/null || true
  wait $pid 2>/dev/null
  echo "$?" > "$E/real-$label-server.rc"
}
D=$(pwd)/..
run_case vuln-attack  "$D/build-vuln-asan/hw/vfb" 6101 attack
run_case vuln-safe    "$D/build-vuln-asan/hw/vfb" 6102 safe
run_case fixed-attack "$D/build-fixed-asan/hw/vfb" 6103 attack
run_case fixed-safe   "$D/build-fixed-asan/hw/vfb" 6104 safe
check 'Vulnerable live server dies after crafted RenderLarge' \
  "$E/real-vuln-attack-client.log" 'SERVER_ALIVE=NO (server closed connection)'
check 'Live vulnerable ASan WRITE-4096 in __glXDisp_RenderLarge' \
  "$E/real-vuln-attack-server.log" 'ERROR: AddressSanitizer: heap-buffer-overflow' \
  'WRITE of size 4096' '__glXDisp_RenderLarge' 'glxcmds.c:2205'
check 'Vulnerable server rc=1 under ASan' "$E/real-vuln-attack-server.rc" '1'
check 'Vulnerable server survives safe dataBytes=12' \
  "$E/real-vuln-safe-client.log" 'SERVER_ALIVE=YES'
no_asan "$E/real-vuln-safe-server.log"
check 'Fixed server rejects dataBytes>cmdlen with X11 BadLength (16)' \
  "$E/real-fixed-attack-client.log" 'PENDING_X11_ERROR code=16' 'SERVER_ALIVE=YES'
no_asan "$E/real-fixed-attack-server.log"
check 'Fixed server survives safe dataBytes=12' \
  "$E/real-fixed-safe-client.log" 'SERVER_ALIVE=YES'
no_asan "$E/real-fixed-safe-server.log"
echo "RUN_REAL_OK $P PASS / $F FAIL"
[ "$F" -eq 0 ]
