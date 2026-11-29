#!/bin/sh
# Replayable harness for CVE-2026-138304 (Espruino 2v29 RegExp matchhere).
# Byte-exact vendor slices, harness-only stubs, local argv input. No network.
set -u
D=$(dirname "$0")
cd "$D" || exit 1
mkdir -p evidence slices
: > evidence/run.log
P=0
F=0
emit() { printf '%s\n' "$1" | tee -a evidence/run.log; }
pass() { emit "PASS $1"; P=$((P + 1)); }
fail() { emit "FAIL $1"; F=$((F + 1)); }
has() { grep -q -- "$2" "$1"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
pin() { [ "$(sha "$3")" = "$2" ] && pass "$1" || fail "$1"; }

V=../src/pinned
VULN=$V/jswrap_regexp-2v29.c
FIXED=$V/jswrap_regexp-fixed.c

# --- artifact pins ---------------------------------------------------------
pin pin-vuln-src 482a80f268f8b12209885508388f85aa24fcb752205b89b422fbebabf12a1a47 "$VULN"
pin pin-fixed-src 7d49e772f22454b4487e339b3acb07118f3ab62ff22edfc775bcd93d1f37dc0e "$FIXED"
pin pin-vendor-patch e1a989dbf1f6b8983a0fdbba4f0480e09f8c2bf8ec1c052dd6a7f944a85c565d fix-vendor.patch
pin pin-driver 341ac14e4ce3a4245f7d260f36bc4f925863efb11ce5ac6dfb07490ba094b904 driver.c
pin pin-scaffold 4ed8476f2a67961e121d770f5eb4c1923b840082c43158567449b5ac653135a0 scaffold.h
pin pin-poc 55aa280c4f42df2a5885e46964a0aaefccfd90c119b3461d4800e746356490f4 poc.js
pin pin-safe d78ce6a51c686dfa1843cab80aafa866778a590f14e4896b7bd7726d9d4c166f safe.js
pin pin-chosen 5ac7af13bb3d7aac036b7fb8c1a80d03ed0245be974f00c6b208938f59408f17 chosen.js

# --- byte-exact slices ------------------------------------------------------
printf '#line 28 "jswrap_regexp-2v29.c"\n' > slices/struct.inc
sed -n '28,40p' "$VULN" >> slices/struct.inc
printf '#line 196 "jswrap_regexp-2v29.c"\n' > slices/matchhere-vuln.inc
sed -n '196,268p' "$VULN" >> slices/matchhere-vuln.inc
printf '#line 197 "jswrap_regexp-fixed.c"\n' > slices/matchhere-fixed.inc
sed -n '197,272p' "$FIXED" >> slices/matchhere-fixed.inc

pinh() { [ "$(sha "$3")" = "$2" ] && pass "$1" || fail "$1"; }
pinh pin-slice-struct 9eaf1c3bb49fcc3488a1ac8783b656fda0480c671841dadc8df21e29625da287 slices/struct.inc
pinh pin-slice-vuln d47f1530dc48ebf32a0b9d334b4e3a7a4da1f197a3ade8e1e41c7aedb6bff293 slices/matchhere-vuln.inc
pinh pin-slice-fixed 9159262539a3c79c3ca691ffacfb51e01a30b15fe464062573ddcf9b34d41aa7 slices/matchhere-fixed.inc

has slices/matchhere-vuln.inc 'if (info.groups<MAX_GROUPS) info.groups++;' \
  && pass vendor-write-then-increment || fail vendor-write-then-increment
has slices/matchhere-fixed.inc 'if (info.groups>=MAX_GROUPS) {' \
  && pass vendor-fixed-guard || fail vendor-fixed-guard

# --- tool versions ---------------------------------------------------------
{
  gcc --version | sed -n '1p'
  clang --version | sed -n '1p'
  gdb --version | sed -n '1p'
} > evidence/compiler-versions.txt
pass recorded-versions

# --- builds ----------------------------------------------------------------
CFLAGS='-std=gnu99 -g -O0 -fno-omit-frame-pointer -Wall'
build() { # name source extra-flags log
  cp "$2" slices/matchhere-active.inc
  # shellcheck disable=SC2086
  $3 driver.c -o "$1" $CFLAGS $4 >"$5" 2>&1
}
build driver-plain    slices/matchhere-vuln.inc gcc   ''                    evidence/build-plain.log
build driver-asan     slices/matchhere-vuln.inc gcc   '-fsanitize=address'   evidence/build-asan.log
build driver-asan-fixed slices/matchhere-fixed.inc gcc '-fsanitize=address'  evidence/build-fixed.log
build driver-clang-asan slices/matchhere-vuln.inc clang '-fsanitize=address' evidence/build-clang.log
build driver-clang-asan-fixed slices/matchhere-fixed.inc clang '-fsanitize=address' evidence/build-clang-fixed.log

# --- ASan: two compilers, true stack write past both group arrays ----------
env ASAN_OPTIONS=detect_leaks=0 ./driver-asan attack 65 >evidence/asan-gcc-attack.out 2>&1
[ $? -ne 0 ] && has evidence/asan-gcc-attack.out 'stack-buffer-overflow' \
  && has evidence/asan-gcc-attack.out 'WRITE of size 8' \
  && has evidence/asan-gcc-attack.out 'jswrap_regexp-2v29.c:217' \
  && pass asan-gcc-write8 || fail asan-gcc-write8

env ASAN_OPTIONS=detect_leaks=0 ./driver-clang-asan attack 65 >evidence/asan-clang-attack.out 2>&1
[ $? -ne 0 ] && has evidence/asan-clang-attack.out 'stack-buffer-overflow' \
  && has evidence/asan-clang-attack.out 'WRITE of size 8' \
  && has evidence/asan-clang-attack.out 'jswrap_regexp-2v29.c:217' \
  && pass asan-clang-write8 || fail asan-clang-write8

# --- safe input and vendor-fixed controls ----------------------------------
env ASAN_OPTIONS=detect_leaks=0 ./driver-asan safe 65 >evidence/asan-gcc-safe.out 2>&1
[ $? -eq 0 ] && has evidence/asan-gcc-safe.out 'CASE_DONE safe groups=9' \
  && ! has evidence/asan-gcc-safe.out 'AddressSanitizer' && pass safe-nine-groups || fail safe-nine-groups

env ASAN_OPTIONS=detect_leaks=0 ./driver-asan-fixed attack 65 >evidence/fixed-asan-attack.out 2>&1
[ $? -eq 0 ] && has evidence/fixed-asan-attack.out 'CASE_DONE attack groups=10' \
  && ! has evidence/fixed-asan-attack.out 'AddressSanitizer' && pass vendor-fixed-clean || fail vendor-fixed-clean

env ASAN_OPTIONS=detect_leaks=0 ./driver-clang-asan-fixed attack 65 >evidence/fixed-clang-asan-attack.out 2>&1
[ $? -eq 0 ] && ! has evidence/fixed-clang-asan-attack.out 'AddressSanitizer' \
  && pass clang-vendor-fixed-clean || fail clang-vendor-fixed-clean

./driver-plain attack 65 >evidence/plain-attack.out 2>&1
[ $? -eq 0 ] && has evidence/plain-attack.out 'CASE_DONE attack groups=10 index=65' \
  && pass plain-attack-ran || fail plain-attack-ran

# --- GDB readback: chosen index values land in both out-of-bounds slots ----
if command -v gdb >/dev/null 2>&1; then
  gdb -q -batch -directory ../src/pinned \
    -ex 'break jswrap_regexp-2v29.c:218 if info.groups==9' \
    -ex 'run attack 65' \
    -ex 'printf "GDB_CHOSEN idx=%lu start9=%lu end9=%lu\n", g_index, info.groupStart[9], info.groupEnd[9]' \
    ./driver-plain >evidence/gdb-chosen-65.out 2>&1
  gdb -q -batch -directory ../src/pinned \
    -ex 'break jswrap_regexp-2v29.c:218 if info.groups==9' \
    -ex 'run attack 81' \
    -ex 'printf "GDB_CHOSEN idx=%lu start9=%lu end9=%lu\n", g_index, info.groupStart[9], info.groupEnd[9]' \
    ./driver-plain >evidence/gdb-chosen-81.out 2>&1
  { cat evidence/gdb-chosen-65.out; cat evidence/gdb-chosen-81.out; } >evidence/gdb-readback.out
  has evidence/gdb-chosen-65.out 'GDB_CHOSEN idx=65 start9=65 end9=65' \
    && pass gdb-chosen-65 || fail gdb-chosen-65
  has evidence/gdb-chosen-81.out 'GDB_CHOSEN idx=81 start9=81 end9=81' \
    && pass gdb-chosen-81 || fail gdb-chosen-81
else
  fail gdb-available
fi

# --- observed evidence summary ---------------------------------------------
{
  echo "CVE-2026-138304 Espruino 2v29 pinned-slice observed evidence"
  grep -E 'ERROR: AddressSanitizer|WRITE of size|jswrap_regexp-2v29.c:217' evidence/asan-gcc-attack.out | sed -n '1,4p'
  grep -E 'ERROR: AddressSanitizer|WRITE of size|jswrap_regexp-2v29.c:217' evidence/asan-clang-attack.out | sed -n '1,4p'
  grep 'GDB_CHOSEN' evidence/gdb-readback.out
  echo "SAFE/FIXED: see evidence/asan-gcc-safe.out, fixed-asan-attack.out"
} > evidence/observations.txt
pass recorded-observations

emit "RUN_ALL_OK $P PASS / $F FAIL"
[ "$F" -eq 0 ]
