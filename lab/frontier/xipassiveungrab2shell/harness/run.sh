#!/bin/sh
# Replayable harness for CVE-2026-93523 (X.Org X server XIPassiveUngrabDevice
# modifier validation omission). All inputs are local; no network target.
set -u
D=$(dirname "$0")
cd "$D" || exit 1
mkdir -p evidence
P=0
F=0
pass() { printf 'PASS %s\n' "$1"; P=$((P + 1)); }
fail() { printf 'FAIL %s\n' "$1"; F=$((F + 1)); }
has() { grep -q -- "$2" "$1"; }

V=../src/pinned
T=$V/xorg-server-21.1.24.tar.xz
VULN=$V/xipassivegrab-21.1.24.c
FIX=$V/xipassivegrab-21.1.25.c
GRABS=$V/xorg-server-21.1.24/dix/grabs.c

# --- source pins -----------------------------------------------------------
[ "$(sha256sum "$T" | cut -d' ' -f1)" = 1a4eb36ca65cc3b1b936566d677a9786e13c11cd5806e951ac55f3f5ce3984af ] && pass pin-tarball || fail pin-tarball
[ "$(sha256sum "$VULN" | cut -d' ' -f1)" = 67f8dfb35bf192746394f546945f6e479ffeb78bd88df6f30d60778e1446e668 ] && pass pin-vuln-xipassivegrab || fail pin-vuln-xipassivegrab
[ "$(sha256sum "$FIX" | cut -d' ' -f1)" = 0fe7a04cca421d4c2f682aca2c8d237b000957afbf4992c5b557651022308e9a ] && pass pin-fixed-xipassivegrab || fail pin-fixed-xipassivegrab
[ "$(sha256sum "$GRABS" | cut -d' ' -f1)" = "$(grep '^PIN_GRABS=' PROVENANCE.md | cut -d= -f2)" ] && pass pin-grabs || fail pin-grabs

# --- builds ----------------------------------------------------------------
CFLAGS='-g -O0 -fno-omit-frame-pointer'
gcc $CFLAGS -o driver-plain driver.c 2>evidence/build-plain.log && pass build-gcc-plain || fail build-gcc-plain
gcc $CFLAGS -fsanitize=address -o driver-asan driver.c 2>>evidence/build-plain.log && pass build-gcc-asan || fail build-gcc-asan
gcc $CFLAGS -DFIXED -o driver-fixed driver.c 2>>evidence/build-plain.log && pass build-gcc-fixed || fail build-gcc-fixed
clang $CFLAGS -fsanitize=address -o driver-clang-asan driver.c 2>evidence/build-clang.log && pass build-clang-asan || fail build-clang-asan
WRAP='-Wl,--wrap=malloc,--wrap=free'
gcc -g3 -O0 -fno-omit-frame-pointer $WRAP -o marker marker.c 2>>evidence/build-plain.log && pass build-gcc-marker || fail build-gcc-marker
gcc $CFLAGS -DFIXED $WRAP -o marker-fixed marker.c 2>>evidence/build-plain.log && pass build-gcc-marker-fixed || fail build-gcc-marker-fixed

# --- plain layout build: chosen offset, constrained bit-clear --------------
./marker 0x00 >evidence/plain-safe-00.out 2>&1
has evidence/plain-safe-00.out 'OFFSET=0 ' && has evidence/plain-safe-00.out 'MATCH=YES' && pass plain-inbounds-00 || fail plain-inbounds-00
./marker 0xff >evidence/plain-boundary-ff.out 2>&1
has evidence/plain-boundary-ff.out 'OFFSET=28 ' && has evidence/plain-boundary-ff.out 'MATCH=YES' && pass plain-inbounds-ff || fail plain-inbounds-ff
./marker 0x100 >evidence/plain-oob-100.out 2>&1
has evidence/plain-oob-100.out 'OFFSET=32 ' && has evidence/plain-oob-100.out 'CHOSEN_BYTE=0xa4' && has evidence/plain-oob-100.out 'MATCH=YES' && pass plain-oob-first-word || fail plain-oob-first-word
./marker 0x10000 >evidence/plain-chosen-10000.out 2>&1
has evidence/plain-chosen-10000.out 'IDX=2048 OFFSET=8192 ' && has evidence/plain-chosen-10000.out 'CHOSEN_BYTE=0xa4' && has evidence/plain-chosen-10000.out 'MATCH=YES' && pass plain-chosen-offset-8192 || fail plain-chosen-offset-8192
./marker 0x20000 >evidence/plain-chosen-20000.out 2>&1
has evidence/plain-chosen-20000.out 'IDX=4096 OFFSET=16384 ' && has evidence/plain-chosen-20000.out 'MATCH=YES' && pass plain-chosen-offset-16384 || fail plain-chosen-offset-16384
./marker 0x101 >evidence/plain-bit1-control.out 2>&1
has evidence/plain-bit1-control.out 'OFFSET=32 ' && has evidence/plain-bit1-control.out 'MATCH=YES' && pass plain-bit-clear-constraint || fail plain-bit-clear-constraint

# --- fixed gate ------------------------------------------------------------
./marker-fixed 0x10000 >evidence/fixed-attack.out 2>&1
has evidence/fixed-attack.out 'RETURN=1 GATE=BADVALUE' && has evidence/fixed-attack.out 'SINK=NO' && pass fixed-rejects-attack || fail fixed-rejects-attack
./marker-fixed 0xff >evidence/fixed-safe.out 2>&1
has evidence/fixed-safe.out 'RETURN=0' && has evidence/fixed-safe.out 'SINK=YES' && pass fixed-allows-safe || fail fixed-allows-safe
./driver-fixed 0x10000 >evidence/fixed-driver-attack.out 2>&1
has evidence/fixed-driver-attack.out 'RETURN=1 GATE=BADVALUE' && pass fixed-driver-rejects || fail fixed-driver-rejects

# --- ASan ------------------------------------------------------------------
./driver-asan 0xff >evidence/asan-safe.out 2>&1; R=$?
[ "$R" -eq 0 ] && ! has evidence/asan-safe.out 'AddressSanitizer' && pass asan-safe-clean || fail asan-safe-clean
./driver-asan 0x100 >evidence/asan-oob-100.out 2>&1; R=$?
[ "$R" -ne 0 ] && has evidence/asan-oob-100.out 'heap-buffer-overflow' && has evidence/asan-oob-100.out 'READ of size 4' && has evidence/asan-oob-100.out 'fn-vuln.inc:27' && has evidence/asan-oob-100.out '32-byte region' && pass asan-oob-near || fail asan-oob-near
./driver-asan 0x10000 >evidence/asan-oob-10000.out 2>&1; R=$?
[ "$R" -ne 0 ] && has evidence/asan-oob-10000.out 'heap-buffer-overflow' && has evidence/asan-oob-10000.out 'fn-vuln.inc:27' && pass asan-oob-chosen || fail asan-oob-chosen
./driver-clang-asan 0x100 >evidence/asan-clang-oob.out 2>&1; R=$?
[ "$R" -ne 0 ] && has evidence/asan-clang-oob.out 'heap-buffer-overflow' && has evidence/asan-clang-oob.out 'fn-vuln.inc:27' && pass asan-clang-oob || fail asan-clang-oob
./driver-clang-asan 0xff >evidence/asan-clang-safe.out 2>&1; R=$?
[ "$R" -eq 0 ] && ! has evidence/asan-clang-safe.out 'AddressSanitizer' && pass asan-clang-safe || fail asan-clang-safe

# --- GDB: chosen offset observed at the sink -------------------------------
if command -v gdb >/dev/null 2>&1; then
    gdb -q -batch -x gdb-chosen.cmd ./marker >evidence/gdb-chosen.out 2>&1
    has evidence/gdb-chosen.out 'SINK_PRE detail=0x10000 idx=2048' && has evidence/gdb-chosen.out 'SINK_POST word=0xa5a5a5a4 offset=8192' && pass gdb-chosen-offset || fail gdb-chosen-offset
else
    fail gdb-chosen-offset
fi

printf 'RUN_ALL_OK %d PASS / %d FAIL\n' "$P" "$F"
[ "$F" -eq 0 ]
