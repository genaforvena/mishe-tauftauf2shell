#!/bin/bash
# Bounded live-heap-field experiment on 127.0.0.1 only.
# baseline: pinned 0x44 payload; chosen: 8 chosen bytes at largeCmdBuf+24;
# safe: dataBytes=12. Canonical run.sh/run_real.sh/run_gdb.sh untouched.
set -u
cd "$(dirname "$0")" || exit 2
E=../evidence
X=$(pwd)/../build-vuln-plain/hw/vfb/Xvfb
[ -x "$X" ] || { echo "plain Xvfb missing; build build-vuln-plain first"; exit 2; }

run_case() {
  local mode="$1" value="$2" tag="$3"
  gdb -q -batch -x groom_gdb.cmd --args "$X" :107 -listen tcp -port 6107 \
      -ac -screen 0 640x480x24 -nolisten unix > "$E/groom-$tag-server.log" 2>&1 &
  local G=$!
  sleep 4
  python3 groom_client.py 127.0.0.1 6107 "$mode" "$value" \
      > "$E/groom-$tag-client.log" 2>&1
  sleep 2
  kill $G 2>/dev/null || true
  wait $G 2>/dev/null || true
  echo "--- $tag ($mode, 0x$value) ---"
  grep -E 'PRE_DST=|POST_DST=|GROOM_MODE=|STRESS_SEND=|SERVER_ALIVE=|FINAL_ALIVE=|corrupted top size|SIGABRT' \
      "$E/groom-$tag-server.log" "$E/groom-$tag-client.log" || true
}

run_case baseline 4444444444444444 baseline
TOP=$(grep -m1 -o 'PRE_TOPSIZE=0x[0-9a-fA-F]*' \
      "$E/groom-baseline-server.log" | cut -d= -f2)
[ -n "$TOP" ] || { echo "FAIL baseline: no PRE_TOPSIZE in server log"; exit 2; }
echo "BASELINE_PRISTINE_TOP_SIZE=$TOP"
run_case chosen "${TOP#0x}" chosen
run_case safe 0 safe
