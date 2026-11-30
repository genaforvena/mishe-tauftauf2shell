#!/bin/sh
# Depth replay for CVE-2026-85218: whole pinned avrcp.c shim + pinned-function
# harness sweep. No sockets, no Bluetooth hardware, no external system.
set -eu
cd "$(dirname "$0")"
mkdir -p evidence

BLUEZ=../src/bluez-5.87
CFLAGS="-std=gnu11 -g -O0 -fno-omit-frame-pointer -fno-stack-protector \
  -DBLUETOOTH_PLUGIN_BUILTIN -DVERSION=\"5.87\" \
  -I$BLUEZ -I$BLUEZ/src -I$BLUEZ/profiles/audio -I$BLUEZ/src/shared \
  -I$BLUEZ/lib -I$BLUEZ/gdbus $(pkg-config --cflags glib-2.0 dbus-1)"

# shellcheck disable=SC2086
gcc $CFLAGS -c ../src/avrcp-v587.c -o avrcp-full.o
sh make-stubs.sh avrcp-full.o stubs.c
# shellcheck disable=SC2086
gcc $CFLAGS fullfile-driver.c stubs.c -o fullfile-driver \
  $(pkg-config --libs glib-2.0 dbus-1)

# The pinned harness driver is compiled fresh here; the immutable harness
# directory itself is never written by this experiment.
gcc -std=gnu11 -g -O0 -fno-omit-frame-pointer -fno-stack-protector \
  -o plain-depth ../harness/driver.c

if setarch -R /bin/true 2>/dev/null; then PIN="setarch -R"; else PIN=""; fi

{
  echo "# full pinned avrcp.c, ASLR pinned, 3 runs per count"
  echo "# format: count rc parser_returned captured_line"
  for n in 4 5 8 16 32 64 96 128 255; do
    for rep in 1 2 3; do
      set +e
      # shellcheck disable=SC2086
      out=$($PIN ./fullfile-driver "$n" 2>&1)
      rc=$?
      set -e
      ret=$(printf '%s\n' "$out" | grep -c PARSER_RETURNED || true)
      cap=$(printf '%s\n' "$out" | grep 'CAPTURED len=' || true)
      printf 'n=%-3s rc=%-3s returned=%s %s\n' "$n" "$rc" "$ret" "$cap"
    done
  done
  echo "# pinned-function harness (driver.c verbatim), 3 runs per count"
  for n in 4 5 8 16 32 64 96 128 255; do
    for rep in 1 2 3; do
      set +e
      out=$(./plain-depth rsp "$n" 2>&1)
      rc=$?
      set -e
      ret=$(printf '%s\n' "$out" | grep -c PARSER_RETURNED || true)
      cap=$(printf '%s\n' "$out" | grep 'CAPTURED len=' || true)
      printf 'n=%-3s rc=%-3s returned=%s %s\n' "$n" "$rc" "$ret" "$cap"
    done
  done
} > evidence/sweep.out

gdb -q -batch -x frames.gdb ./fullfile-driver 2>&1 \
  | sed -E 's/process [0-9]+/process PID/g' > evidence/frames.out

# Accepted-byte substitution probe: change the 5th accepted ID in a 128-ID
# reply. The same byte is written past attrs[4], so a change also perturbs
# the parser's own frame state; record whether sink 2 is still reached.
: > evidence/chosen.out
for v in 1 2 3 4; do
  gdb -q -batch -ex 'break driver.c:136' -ex 'run rsp 128' \
      -ex "set operands[12]=$v" -ex 'continue' ./plain-depth 2>&1 \
      | sed -E 's/process [0-9]+/process PID/g' > "evidence/chosen-ID-$v.out"
  printf 'ID5=%s ' "$v" >> evidence/chosen.out
  grep -m1 -E 'CAPTURED len=|SIGSEGV|exited normally' \
      "evidence/chosen-ID-$v.out" >> evidence/chosen.out || true
done

echo "DEPTH_SWEEP_LINES=$(wc -l < evidence/sweep.out)"
echo "DEPTH_FULLFILE_SINK2=$(grep -c 'CAPTURED len=769' evidence/sweep.out || true)"
echo "DEPTH_CHOSEN_SINK2=$(grep -c 'CAPTURED len=' evidence/chosen.out || true)"
