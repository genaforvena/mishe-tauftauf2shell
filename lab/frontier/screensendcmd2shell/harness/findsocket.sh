#!/bin/sh
# Second real-client sink: FindSocket()'s unchecked append at socket.c:196.
# Stock `screen -X echo hi` with STY unset; attacker-controlled SCREENDIR
# directory-entry name. Loopback/local only, no server, listener or wire.
set -eu
cd "$(dirname "$0")/.."
sha256sum -c SHA256SUMS >/dev/null
for arm in vuln-asan fixed-asan vuln-asanrec; do
    test -x "build-$arm/screen" || { echo "run harness/build.sh first"; exit 1; }
done

WORK=$PWD/probe
OUT=$PWD/evidence/findsocket
mkdir -p "$WORK" "$OUT"
if [ -f "$OUT/SHA256SUMS" ]; then
    (cd "$OUT" && sha256sum -c SHA256SUMS >/dev/null)
fi

# Two deterministic SCREENDIR paths of exactly 3899 bytes.
mk_deep() {
    d="$WORK/find-$1"
    rm -rf "$d"
    mkdir -p "$d"
    p="$d"
    while [ ${#p} -lt 3643 ]; do
        comp=$(printf 'a%.0s' $(seq 1 200))
        p="$p/$comp"
        mkdir "$p"
    done
    need=$((3899 - ${#p} - 1))
    comp=$(printf 'a%.0s' $(seq 1 "$need"))
    p="$p/$comp"
    mkdir "$p"
    eval "$2=\$p"
}
mk_deep safe spsafe
mk_deep vuln spvuln
touch "$spsafe/s"
longname=$(printf 'D%.0s' $(seq 1 255))
(cd "$spvuln" && touch "$longname")   # relative: absolute path would exceed PATH_MAX

run_screen() {
    name=$1 dir=$2 spdir=$3
    set +e
    (cd "$dir" && env -u STY SCREENDIR="$spdir" TERM=dumb \
      ASAN_OPTIONS=detect_leaks=0 timeout 30 ./screen -X echo hi \
      > "$WORK/find-$name.raw" 2>&1)
    echo $? > "$OUT/$name.rc"
    set -e
}

run_screen vuln-asan build-vuln-asan "$spvuln"
run_screen fixed-asan build-fixed-asan "$spvuln"
run_screen safe build-vuln-asan "$spsafe"

set +e
(cd build-vuln-asanrec && env -u STY SCREENDIR="$spvuln" TERM=dumb \
  ASAN_OPTIONS=halt_on_error=0:detect_leaks=0 timeout 60 \
  gdb -q -batch -x ../harness/gdb-findsocket.cmd ./screen \
  > "$WORK/find-gdb.raw" 2>&1)
echo $? > "$OUT/gdb-chosen.rc"
set -e

norm() {
    sed -E -e 's/==[0-9]+==//g' -e 's/0x[0-9a-f]+/ADDR/g' \
      -e 's#[^ ]*/build-[a-z-]*/attacher.c#attacher.c#g' \
      -e 's#[^ ]*/build-[a-z-]*/socket.c#socket.c#g' \
      -e 's#[^ ]*/build-[a-z-]*/screen.c#screen.c#g' "$1"
}
norm "$WORK/find-vuln-asan.raw" | grep -E \
  'ERROR: AddressSanitizer|WRITE of size|is located|in FindSocket|in SendCmdMessage|in main|SUMMARY' \
  > "$OUT/vuln-asan-stable.out"
grep -E 'No screen session found|AddressSanitizer' "$WORK/find-fixed-asan.raw" \
  > "$OUT/fixed-asan-stable.out" || true
grep -E 'There is a screen on|Remote or dead|No screen session found|AddressSanitizer' \
  "$WORK/find-safe.raw" > "$OUT/safe-stable.out" || true
grep -E 'SDIRLEN=|BYTES |NEIGHBOR ' "$WORK/find-gdb.raw" \
  > "$OUT/gdb-chosen-stable.out" || true

pass=0
fail=0
check() {
    if [ "$1" -eq 1 ]; then pass=$((pass + 1)); echo "PASS $2"
    else fail=$((fail + 1)); echo "FAIL $2"; fi
}
check "$(grep -c 'ERROR: AddressSanitizer: global-buffer-overflow' "$OUT/vuln-asan-stable.out")" vuln-find-global-overflow
check "$(grep -c 'WRITE of size 257' "$OUT/vuln-asan-stable.out")" vuln-find-write-size
check "$(grep -c "is located 0 bytes after global variable 'SocketPath'" "$OUT/vuln-asan-stable.out")" vuln-find-socketpath-end
check "$(grep -c "is located 62 bytes before global variable 'attach_tty_name_in_ns'" "$OUT/vuln-asan-stable.out")" vuln-find-real-neighbor
check "$(grep -c 'in FindSocket .*socket.c:196' "$OUT/vuln-asan-stable.out")" vuln-find-sink-line
check "$(grep -c 'in SendCmdMessage .*attacher.c:424' "$OUT/vuln-asan-stable.out")" vuln-find-caller
check "$(grep -c 'in main .*screen.c:950' "$OUT/vuln-asan-stable.out")" vuln-find-real-caller
check "$(grep -c 'Socket path too long\|No screen session found' "$OUT/fixed-asan-stable.out")" fixed-find-guard
check "$(grep -c 'AddressSanitizer' "$OUT/fixed-asan-stable.out" | grep -c '^0$')" fixed-find-clean
check "$(grep -c 'AddressSanitizer' "$OUT/safe-stable.out" | grep -c '^0$')" safe-find-clean
check "$(grep -c 'SDIRLEN=3899 SOCKETPATH_LEN=4155 NAMELEN=255' "$OUT/gdb-chosen-stable.out")" gdb-find-lengths
check "$(grep -c '^BYTES.*0x44 0x44 0x44 0x44 0x44 0x44 0x44 0x44' "$OUT/gdb-chosen-stable.out")" gdb-find-chosen-bytes
check "$(grep -c '^NEIGHBOR 0,16,64,200,239,240: 0 0 0 0 0 0' "$OUT/gdb-chosen-stable.out")" gdb-find-neighbor-clean
if [ "$fail" -eq 0 ]; then echo "RUN_FIND_OK $pass PASS / $fail FAIL"
else echo "RUN_FIND_FAIL $pass PASS / $fail FAIL"; exit 1; fi
