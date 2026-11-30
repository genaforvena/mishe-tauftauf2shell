#!/bin/sh
# Read-only GDB frame inspection at the wire-reached faulting frame.
set -u
cd "$(dirname "$0")" || exit 2
EV=evidence
g++ -O0 -g -fno-stack-protector -std=c++11 -o wire-vuln-plain wire-vuln.cpp || exit 2
python3 wire-server.py "$EV/frame.port" "$EV/frame.server.log" 120 A &
spid=$!
i=0
while [ ! -s "$EV/frame.port" ]; do
  sleep 0.05
  i=$((i+1))
  [ "$i" -gt 100 ] && break
done
port=$(cat "$EV/frame.port")
python3 -c 'import sys; src=open("frame-wire.gdb").read(); open(sys.argv[2],"w").write(src.replace("PORT", sys.argv[1]))' "$port" "$EV/frame.gdb"
gdb -q -batch -x "$EV/frame.gdb" --args ./wire-vuln-plain "$port" >"$EV/frame-wire.log" 2>&1
rc=$?
kill "$spid" 2>/dev/null
wait "$spid" 2>/dev/null
echo "FRAME rc=$rc port=$port"
