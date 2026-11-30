#!/bin/sh
# Read-only GDB inspection of chosen bytes at the wire-reached faulting frame.
set -u
cd "$(dirname "$0")" || exit 2
EV=evidence
g++ -O0 -g -fno-stack-protector -std=c++11 -o wire-vuln-plain wire-vuln.cpp || exit 2
rm -f "$EV/readback.port"
python3 wire-server.py "$EV/readback.port" "$EV/readback.server.log" 120 A &
spid=$!
i=0
while [ ! -s "$EV/readback.port" ]; do
  sleep 0.05
  i=$((i+1))
  [ "$i" -gt 100 ] && break
done
port=$(cat "$EV/readback.port")
python3 -c 'import sys; src=open("readback-wire.gdb").read(); open(sys.argv[2],"w").write(src.replace("PORT", sys.argv[1]))' "$port" "$EV/readback.gdb"
gdb -q -batch -x "$EV/readback.gdb" --args ./wire-vuln-plain "$port" >"$EV/readback-wire.log" 2>&1
rc=$?
kill "$spid" 2>/dev/null
wait "$spid" 2>/dev/null
echo "READBACK rc=$rc port=$port"
