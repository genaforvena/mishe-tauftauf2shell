#!/bin/sh
# Replayable harness for CVE-2026-138159 (edbrowse 3.8.19 stringAndBytes).
# Byte-exact vendor/fix function slices + harness-only driver. Loopback-free.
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
has() { grep -qF -- "$2" "$1"; }
hasnt() { ! grep -qF -- "$2" "$1"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
pin() { [ "$(sha "$3")" = "$2" ] && pass "$1" || fail "$1"; }

V=../src/pinned/stringfile-3.8.19.c
PATCH=../src/patch-cce285327.patch
TAR=../src/v3.8.19.tar.gz

pin pin-vendor-src 4e2494c4cd40d681afd68af77a8da40916baf875f23a2f1c33c8429f0d02da18 "$V"
pin pin-fix-patch a6085b25cf193df80edd3b8056910fd84d2f3d6c219d60306edf3f34adb83af2 "$PATCH"
pin pin-vendor-tarball 8ebfd92b5200e8b2190e104b9ce4edd6e3c38276449716cfc69705bf71c891a3 "$TAR"
pin pin-driver 5f05b55ec3643a5e1cfdc69063424583f80921e553359222797e204be7997ad8 driver.c

# --- regenerate byte-exact slices -----------------------------------------
printf '#line 260 "stringfile-3.8.19.c"\n' > slices/vuln.inc
sed -n '260,280p' "$V" >> slices/vuln.inc
{ printf '#line 143 "patch-cce285327.patch"\n'
  sed -n '143,184p' "$PATCH" | grep -v '^-' | sed 's/^[-+ ]//'
} > slices/fixed.inc
{
  printf 'vendor slice   '; sha slices/vuln.inc
  printf 'fixed slice    '; sha slices/fixed.inc
} > evidence/slice-sha.txt
has slices/vuln.inc 'memcpy(p + oldlen, t, cnt);' \
  && pass vendor-store-present || fail vendor-store-present
hasnt slices/vuln.inc 'INT_MAX' \
  && pass vendor-has-no-guard || fail vendor-has-no-guard
has slices/fixed.inc '(long long)oldlen + (long long)cnt + 1 > (long long)INT_MAX' \
  && pass fixed-guard-present || fail fixed-guard-present
{
  gcc --version | sed -n '1p'
  clang --version | sed -n '1p'
} > evidence/compiler-versions.txt
pass recorded-versions

# --- builds ----------------------------------------------------------------
CFLAGS='-std=gnu99 -g -O0 -fno-omit-frame-pointer -Wall'
build() { $2 driver.c -o "$1" $CFLAGS $3 >"$4" 2>&1; }
cp slices/vuln.inc slices/sink.inc
build driver-plain        gcc   ''                            evidence/build-plain.log
build driver-asan         gcc   '-fsanitize=address'          evidence/build-asan.log
build driver-clang-asan   clang '-fsanitize=address'          evidence/build-clang-asan.log
cp slices/fixed.inc slices/sink.inc
build driver-fixed-asan   gcc   '-fsanitize=address'          evidence/build-fixed-asan.log
pass all-builds

# --- R2/R4: INT_MAX wrap, chosen bytes at chosen ~2 GiB offset --------------
cp slices/vuln.inc slices/sink.inc
build driver-plain        gcc   ''                            evidence/build-plain.log
./driver-plain wrap-plain > evidence/wrap-plain.out 2>&1
has evidence/wrap-plain.out 'WRAP_OK len_after=-2147483601 p_same=1 first=0x03' \
  && pass wrap-accounting-and-chosen-bytes || fail wrap-accounting-and-chosen-bytes

# --- R4: negative-length derived underwrite, chosen bytes below pointer ----
./driver-plain under-plain > evidence/under-plain.out 2>&1
has evidence/under-plain.out 'UNDER_OK len_after=1024 p_same=1' \
  && pass underwrite-chosen-bytes || fail underwrite-chosen-bytes

# --- R3: ASan heap-buffer-overflow through the verbatim vendor store ------
env ASAN_OPTIONS=detect_leaks=0 ./driver-asan under-asan > evidence/asan-gcc-under.out 2>&1
has evidence/asan-gcc-under.out 'heap-buffer-overflow' \
  && has evidence/asan-gcc-under.out 'WRITE of size 2048' \
  && has evidence/asan-gcc-under.out 'stringfile-3.8.19.c:278' \
  && has evidence/asan-gcc-under.out 'stringAndBytes' \
  && pass asan-gcc-underwrite || fail asan-gcc-underwrite
env ASAN_OPTIONS=detect_leaks=0 ./driver-clang-asan under-asan > evidence/asan-clang-under.out 2>&1
has evidence/asan-clang-under.out 'heap-buffer-overflow' \
  && has evidence/asan-clang-under.out 'WRITE of size 2048' \
  && pass asan-clang-underwrite || fail asan-clang-underwrite

# --- fixed control: vendor guard rejects the INT_MAX origin ---------------
env ASAN_OPTIONS=detect_leaks=0 ./driver-fixed-asan fixed-origin > evidence/fixed-origin.out 2>&1
has evidence/fixed-origin.out 'FIXED_REJECT' \
  && hasnt evidence/fixed-origin.out 'FIXED_ORIGIN_UNEXPECTED_OK' \
  && pass fixed-origin-rejects || fail fixed-origin-rejects

emit "RUN_SUMMARY $P PASS / $F FAIL"
[ "$F" -eq 0 ] && emit 'RUN_ALL_OK' || emit 'RUN_FAILED'
[ "$F" -eq 0 ]
