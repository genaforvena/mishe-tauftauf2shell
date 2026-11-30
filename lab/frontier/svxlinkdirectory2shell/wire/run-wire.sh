#!/bin/sh
# One bounded loopback experiment: real 127.0.0.1 TCP station-list bytes reach
# the pinned setData() sink through an upstream-derived call-list state machine.
set -u
cd "$(dirname "$0")" || exit 2
EV=evidence
mkdir -p "$EV"
python3 gen_wire.py || exit 2
CFLAGS="-O0 -g -fsanitize=address -fno-stack-protector -std=c++11"
g++ $CFLAGS -o wire-vuln wire-vuln.cpp 2>"$EV/build-vuln.log" || exit 2
g++ $CFLAGS -o wire-fixed wire-fixed.cpp 2>"$EV/build-fixed.log" || exit 2

run_arm() {
  name=$1; bin=$2; len=$3; fill=$4
  rm -f "$EV/$name.port"
  python3 wire-server.py "$EV/$name.port" "$EV/$name.server.log" "$len" "$fill" &
  spid=$!
  i=0
  while [ ! -s "$EV/$name.port" ]; do
    sleep 0.05
    i=$((i+1))
    [ "$i" -gt 100 ] && break
  done
  port=$(cat "$EV/$name.port")
  ASAN_OPTIONS=abort_on_error=1:detect_leaks=0 "$bin" "$port" >"$EV/$name.client.log" 2>&1
  rc=$?
  kill "$spid" 2>/dev/null
  wait "$spid" 2>/dev/null
  echo "$name rc=$rc port=$port"
}

run_arm vuln-120 ./wire-vuln 120 A
run_arm vuln-44 ./wire-vuln 44 A
run_arm fixed-120 ./wire-fixed 120 A
run_arm fixed-44 ./wire-fixed 44 A
echo RUN_WIRE_DONE
