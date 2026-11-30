#!/bin/sh
# Real-library replay for CVE-2026-138373 (Starlink AST axis permutation).
# Unlike harness/run.sh, this exercises the actual public API:
#   astFrame -> astWrite (native dump) -> one Prm1 patch -> astRead -> astWrite
# The second astWrite is what invokes Frame's Dump() sink at frame.c:14397.
# Only local pinned sources and locally generated dumps are used; no network,
# no service, no external target.
set -u
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
mkdir -p evidence dumps build-plain build-fixed asanobj
: > evidence/run.log

P=0
F=0
emit() { printf '%s\n' "$1" | tee -a evidence/run.log; }
pass() { emit "PASS $1"; P=$((P + 1)); }
fail() { emit "FAIL $1"; F=$((F + 1)); }
has() { grep -q -- "$2" "$1"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
pin() { [ "$(sha "$3")" = "$2" ] && pass "$1" || fail "$1"; }

V=../src
V50=$(cd "$V/ast-9.5.0" && pwd)
V60=$(cd "$V/ast-9.6.0" && pwd)
F50=$V50/src/frame.c
F60=$V60/src/frame.c

# --- provenance pins -------------------------------------------------------
pin pin-tar-950 e79ac4f9645f10b2be5c573a47d998b637d67d603773c2943c2829f705bbc13e "$V/ast-9.5.0.tar.gz"
pin pin-tar-960 928f59e03e1b9bd787f757036408f3a5723d6c9ab08bf43783041f16d348b7d3 "$V/ast-9.6.0.tar.gz"
pin pin-frame-950 783320efd48a67b8422d4ca842a37bd83745da1378661a5f16328f916fa46176 "$F50"
pin pin-frame-960 c406f5f8c1e4a4458095369ef4f359a72b7aa5cb39ce1905e09efdbfb15cf251 "$F60"
pin pin-driver fa5d745b355de401eea64fb1de46643c0cccf3dc51ca48a07078b11cd6ef2186 gen-rt.c
pin pin-dump-good f44af65c16b2342a949d347e3db084e1683b80255979a4d7314036b6a3c3155d dumps/native-good.ast
pin pin-dump-bad 50bf4811757ecd65f9d6b9421d6e795e97297cd045bc0b67fd76c3cfbb227ca9 dumps/native-bad.ast

# The patched dump differs from the genuine one ONLY by the inserted Prm1 line.
diff -u dumps/native-good.ast dumps/native-bad.ast > evidence/dump-diff.txt 2>&1
[ "$(grep -c '^+    Prm1 = 9' evidence/dump-diff.txt)" -eq 1 ] &&
   [ "$(grep -c '^-' evidence/dump-diff.txt)" -eq 1 ] &&
   pass dump-diff-single-line || fail dump-diff-single-line

{
   gcc --version | head -1
   clang --version | head -1
   cmake --version | head -1
   printf 'GOOD_DUMP_SHA=%s\n' "$(sha dumps/native-good.ast)"
   printf 'BAD_DUMP_SHA=%s\n' "$(sha dumps/native-bad.ast)"
} > evidence/versions.txt
pass recorded-versions

# --- library builds (plain 9.5.0, plain 9.6.0) -----------------------------
cmake_common="-DBUILD_TESTING=OFF -DBUILD_SHARED_LIBS=OFF -DAST_WITH_YAML=OFF -DAST_WITH_PTHREADS=OFF -DAST_ENABLE_WARNINGS=OFF"
for pair in "build-plain $V50" "build-fixed $V60"; do
   set -- $pair
   dir=$1; src=$2
   if [ ! -f "$dir/libast.a" ]; then
      ( cd "$dir" && cmake -DCMAKE_BUILD_TYPE=Debug $cmake_common "$src" \
           >configure.log 2>&1 && make -j2 >make.log 2>&1 )
   fi
   [ -f "$dir/libast.a" ] && pass "build-$dir" || fail "build-$dir"
done

# --- targeted ASan: only frame.c instrumented, rest of library unchanged ---
if [ ! -f build-plain/libast-asanframe.a ]; then
   inc="-I$D/build-plain -I$D/build-plain/src -I$V50 -I$V50/src -I$V50/wcslib"
   cc -DHAVE_CONFIG_H -Dast_EXPORTS $inc -g -std=gnu99 -fPIC \
      -fsanitize=address -fno-omit-frame-pointer \
      -c "$F50" -o asanobj/frame.c.o >evidence/asan-frame-build.log 2>&1 &&
      cp build-plain/libast.a build-plain/libast-asanframe.a &&
      ar r build-plain/libast-asanframe.a asanobj/frame.c.o &&
      ranlib build-plain/libast-asanframe.a
fi
[ -f build-plain/libast-asanframe.a ] && pass build-targeted-asan-frame ||
   fail build-targeted-asan-frame

# --- link the real-API driver against each library -------------------------
LIBS="-l:libast_err.a -l:libast_grf_2.0.a -l:libast_grf_3.2.a -l:libast_grf_5.6.a -l:libast_grf_log.a -l:libast_grf3d.a -l:libast_pal.a -l:libast_cminpack.a"
link_driver() { # <builddir> <archive-name> <output>
   gcc -g -O0 -Ibuild-plain gen-rt.c -o "$3" -L"$1" \
      -l:"$2" $LIBS -l:"$2" $LIBS -lm -lpthread
}
link_driver build-plain libast.a gen-rt-plain >evidence/build-gen-plain.log 2>&1 &&
   pass link-plain || fail link-plain
link_driver build-fixed libast.a gen-rt-fixed >evidence/build-gen-fixed.log 2>&1 &&
   pass link-fixed || fail link-fixed
gcc -g -O0 -fsanitize=address -fno-omit-frame-pointer -Ibuild-plain gen-rt.c \
   -o gen-rt-asan -Lbuild-plain -l:libast-asanframe.a $LIBS \
   -l:libast-asanframe.a $LIBS -lm -lpthread >evidence/build-gen-asan.log 2>&1 &&
   pass link-targeted-asan || fail link-targeted-asan

# --- real-path outcomes ----------------------------------------------------
./gen-rt-plain rt dumps/native-good.ast evidence/plain-good-out.ast \
   >evidence/plain-good.out 2>&1
[ $? -eq 0 ] && has evidence/plain-good.out 'WRITE result=1' &&
   ! has evidence/plain-good.out 'AST: Error' &&
   pass plain-identity-clean || fail plain-identity-clean

./gen-rt-plain rt dumps/native-bad.ast evidence/plain-bad-out.ast \
   >evidence/plain-bad.out 2>&1
[ $? -ne 0 ] && has evidence/plain-bad.out 'Axis index' &&
   has evidence/plain-bad.out 'invalid' &&
   pass plain-patched-corrupts-dump || fail plain-patched-corrupts-dump

env ASAN_OPTIONS=detect_leaks=0 ./gen-rt-asan rt dumps/native-good.ast \
   evidence/asan-good-out.ast >evidence/asan-good.out 2>&1
[ $? -eq 0 ] && ! has evidence/asan-good.out 'AddressSanitizer' &&
   pass asan-identity-clean || fail asan-identity-clean

env ASAN_OPTIONS=detect_leaks=0 ./gen-rt-asan rt dumps/native-bad.ast \
   evidence/asan-bad-out.ast >evidence/asan-bad.out 2>&1
[ $? -ne 0 ] && has evidence/asan-bad.out 'heap-buffer-overflow' &&
   has evidence/asan-bad.out 'WRITE of size 4' &&
   has evidence/asan-bad.out 'src/frame.c:14397' &&
   has evidence/asan-bad.out '20 bytes after 36-byte region' &&
   pass asan-real-sink-oob || fail asan-real-sink-oob

./gen-rt-fixed rt dumps/native-good.ast evidence/fixed-good-out.ast \
   >evidence/fixed-good.out 2>&1
[ $? -eq 0 ] && has evidence/fixed-good.out 'WRITE result=1' &&
   pass fixed-identity-clean || fail fixed-identity-clean

./gen-rt-fixed rt dumps/native-bad.ast evidence/fixed-bad-out.ast \
   >evidence/fixed-bad.out 2>&1
[ $? -ne 0 ] && has evidence/fixed-bad.out 'Invalid axis permutation array' &&
   has evidence/fixed-bad.out 'READ obj=(nil)' &&
   pass fixed-rejects-patched-dump || fail fixed-rejects-patched-dump

{
   printf 'REAL_PATH_VULN=%s\n' "$(sha dumps/native-bad.ast)"
   printf 'REAL_PATH_FIXED_MSG=%s\n' "$(grep -m1 'Invalid axis permutation' evidence/fixed-bad.out)"
   printf 'REAL_PATH_ASAN_SUMMARY=%s\n' "$(grep -m1 'SUMMARY: AddressSanitizer' evidence/asan-bad.out)"
} > evidence/observations.txt
[ -s evidence/observations.txt ] && pass recorded-observations ||
   fail recorded-observations

emit "RUN_REALPATH_OK $P PASS / $F FAIL"
[ "$F" -eq 0 ]
