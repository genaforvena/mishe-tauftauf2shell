#!/bin/sh
# Replayable harness for CVE-2026-138373 (Starlink AST axis permutation).
# Only local pinned source slices and local textual dumps are used; no
# network access and no live service. The three .inc slices are byte-exact
# sed extractions of the pinned frame.c files; all other C is harness-only.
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
verbatim() {
   [ "$(sed -n "$2" "$1" | sha256sum | cut -d' ' -f1)" = "$(sha "$3")" ] &&
      pass "$4" || fail "$4"
}

V=../src
V50=$V/ast-9.5.0
V60=$V/ast-9.6.0
F50=$V50/src/frame.c
F60=$V60/src/frame.c

# --- source and harness pins ----------------------------------------------
pin pin-tar-950 e79ac4f9645f10b2be5c573a47d998b637d67d603773c2943c2829f705bbc13e "$V50.tar.gz"
pin pin-tar-960 928f59e03e1b9bd787f757036408f3a5723d6c9ab08bf43783041f16d348b7d3 "$V60.tar.gz"
pin pin-frame-950 783320efd48a67b8422d4ca842a37bd83745da1378661a5f16328f916fa46176 "$F50"
pin pin-frame-960 c406f5f8c1e4a4458095369ef4f359a72b7aa5cb39ce1905e09efdbfb15cf251 "$F60"
pin pin-slice-loader 960f9d1ea7098c9fe2a13bcb86cf91ff698383add9a596846cce5335a6c241f3 slices/loader-950.inc
pin pin-slice-sink b0a62e80616ee772124ebefc1104c9e1fc23eaa236ffac5714c840d85ca8fdca slices/sink-950.inc
pin pin-slice-validate 4eef0d33e211453891dd0f49574ce981d9a751927e6aa3d29da3b43fc247cc1b slices/validate-960.inc
pin pin-driver b6f8443de4c172ce3b522c4134d7d13c79f3ae4e2b89c818534a70360c5b567f driver.c
pin pin-dump-c f6c23a9e123041e93145428924559d15cd39b97bfd50d850d57468e36afc9086 dump.c
pin pin-scaffold-c 531a4313093ad86763412b4d1355189a7e7e76de9189adec15091ef823a2ee88 scaffold.c
pin pin-scaffold-h 0c92b46b7e560a715a9b35ec441402069bfa58fd38a219b0e7734d386c26517f scaffold.h
pin pin-gdb-cmd 96f287726f6ad9ee9fa5b732632b78c4aa3e3047765a3791c30b3519ee96f29f gdb-readback.cmd
pin pin-dump-identity bfec4e9a7bddffddf1366b9c0786d6e08529ae297f335a38ac5c1a508e4f309a dumps/dump-identity.txt
pin pin-dump-oob 693616c905d8071cdd20ada7580b334e4ee6320071da616d96adaca4daa1886e dumps/dump-oob.txt
pin pin-dump-repeat-inrange 4e8071ba55df61f0cfa61cba2257e8a483cb3d33fea032f4ca157a1b1737c54e dumps/dump-repeat-inrange.txt
pin pin-dump-repeat-oob 2d4af2e8810fb3a37d8d6319deb100465f8755f384906a7080be1347872a9f24 dumps/dump-repeat-oob.txt

verbatim "$F50" '15300,15309p' slices/loader-950.inc verbatim-loader-950-15300-15309
verbatim "$F50" '14384,14397p' slices/sink-950.inc verbatim-sink-950-14384-14397
verbatim "$F60" '2022,2081p' slices/validate-960.inc verbatim-validate-960-2022-2081

# Byte-exact slices stay pristine in .inc files. The one-line #line prefix
# lives in generated wrapper files so ASan/GDB point at original frame.c.
printf '#line 15300 "frame.c"\n' > slices/loader-950.wrapped.inc
cat slices/loader-950.inc >> slices/loader-950.wrapped.inc
printf '#line 14384 "frame.c"\n' > slices/sink-950.wrapped.inc
cat slices/sink-950.inc >> slices/sink-950.wrapped.inc
printf '#line 2022 "frame.c"\n' > slices/validate-960.wrapped.inc
cat slices/validate-960.inc >> slices/validate-960.wrapped.inc
[ "$(sed '1d' slices/loader-950.wrapped.inc | sha256sum | cut -d' ' -f1)" = "$(sha slices/loader-950.inc)" ] && pass wrapper-loader-byte-exact || fail wrapper-loader-byte-exact
[ "$(sed '1d' slices/sink-950.wrapped.inc | sha256sum | cut -d' ' -f1)" = "$(sha slices/sink-950.inc)" ] && pass wrapper-sink-byte-exact || fail wrapper-sink-byte-exact
[ "$(sed '1d' slices/validate-960.wrapped.inc | sha256sum | cut -d' ' -f1)" = "$(sha slices/validate-960.inc)" ] && pass wrapper-validate-byte-exact || fail wrapper-validate-byte-exact
pin pin-wrapper-loader 221198bb77fa3a4c735be87f072d374e0384fee20d60fda97e2e57b8330d9153 slices/loader-950.wrapped.inc
pin pin-wrapper-sink e5040e7030896fb3ad23a2c6c41356da2a74437bd7f19770a2a7a5f848a6bf6b slices/sink-950.wrapped.inc
pin pin-wrapper-validate 90c56722cd3136eca9c6f6e9a32d6edbae79045ac7edf4f901c7bb39306d2bb4 slices/validate-960.wrapped.inc

# --- compiler/tool versions and dump bytes --------------------------------
{
   printf 'gcc: '; gcc --version | sed -n 1p
   printf 'cc (cc --version): '; cc --version | sed -n 1p
   printf 'clang: '; clang --version | sed -n 1p
   if command -v gdb >/dev/null 2>&1; then printf 'gdb: '; gdb --version | sed -n 1p; else printf 'gdb: NOT AVAILABLE\n'; fi
} > evidence/compiler-versions.txt
{
   for f in dumps/*.txt; do
      printf '=== %s sha256=%s\n' "$f" "$(sha "$f")"
      od -An -tx1 -v "$f"
   done
} > evidence/dump-bytes.txt
pass recorded-versions-and-dump-bytes

# --- builds ---------------------------------------------------------------
CFLAGS='-g -O0 -fno-omit-frame-pointer'
gcc $CFLAGS -o driver-plain driver.c dump.c scaffold.c 2>evidence/build-plain.log && pass build-gcc-plain || fail build-gcc-plain
gcc $CFLAGS -fsanitize=address -o driver-asan driver.c dump.c scaffold.c 2>evidence/build-asan.log && pass build-gcc-asan || fail build-gcc-asan
gcc $CFLAGS -DFIXED -fsanitize=address -o driver-fixed driver.c dump.c scaffold.c 2>>evidence/build-asan.log && pass build-gcc-fixed-asan || fail build-gcc-fixed-asan
clang $CFLAGS -fsanitize=address -o driver-clang-asan driver.c dump.c scaffold.c 2>evidence/build-clang.log && pass build-clang-asan || fail build-clang-asan
clang $CFLAGS -DFIXED -fsanitize=address -o driver-clang-fixed driver.c dump.c scaffold.c 2>>evidence/build-clang.log && pass build-clang-fixed-asan || fail build-clang-fixed-asan
gcc -g3 -O0 -DMARKER -o marker driver.c dump.c scaffold.c 2>>evidence/build-plain.log && pass build-gcc-marker || fail build-gcc-marker

# --- plain / readback cases -----------------------------------------------
./driver-plain dumps/dump-identity.txt >evidence/plain-identity.out 2>&1
[ $? -eq 0 ] && has evidence/plain-identity.out 'PERM 0 1 2' && has evidence/plain-identity.out 'SINK_DONE' && pass plain-identity-clean || fail plain-identity-clean

./marker dumps/dump-oob.txt >evidence/marker-oob.out 2>&1
[ $? -eq 0 ] && has evidence/marker-oob.out 'MARKER_WRITE axis=0 prm0=8 offset_bytes=32 value_written=0' && has evidence/marker-oob.out 'MARKER_WRITE axis=1 prm0=1 offset_bytes=4 value_written=1' && has evidence/marker-oob.out 'MARKER_WRITE axis=2 prm0=2 offset_bytes=8 value_written=2' && pass marker-chosen-offsets || fail marker-chosen-offsets

./marker dumps/dump-repeat-oob.txt >evidence/marker-repeat-oob.out 2>&1
[ $? -eq 0 ] && has evidence/marker-repeat-oob.out 'MARKER_WRITE axis=0 prm0=8 offset_bytes=32 value_written=1' && has evidence/marker-repeat-oob.out 'MARKER_WRITE axis=1 prm0=8 offset_bytes=32 value_written=1' && pass marker-repeated-offset || fail marker-repeated-offset

# --- ASan: true 4-byte heap write at verbatim frame.c:14397 ---------------
env ASAN_OPTIONS=detect_leaks=0 ./driver-asan dumps/dump-oob.txt >evidence/asan-gcc-oob.out 2>&1
[ $? -ne 0 ] && has evidence/asan-gcc-oob.out 'heap-buffer-overflow' && has evidence/asan-gcc-oob.out 'WRITE of size 4' && has evidence/asan-gcc-oob.out 'frame.c:14397' && has evidence/asan-gcc-oob.out 'is located 20 bytes after 12-byte region' && pass asan-gcc-oob-write || fail asan-gcc-oob-write

env ASAN_OPTIONS=detect_leaks=0 ./driver-clang-asan dumps/dump-oob.txt >evidence/asan-clang-oob.out 2>&1
[ $? -ne 0 ] && has evidence/asan-clang-oob.out 'heap-buffer-overflow' && has evidence/asan-clang-oob.out 'WRITE of size 4' && has evidence/asan-clang-oob.out 'frame.c:14397' && has evidence/asan-clang-oob.out 'is located 20 bytes after 12-byte region' && pass asan-clang-oob-write || fail asan-clang-oob-write

env ASAN_OPTIONS=detect_leaks=0 ./driver-asan dumps/dump-repeat-oob.txt >evidence/asan-gcc-repeat-oob.out 2>&1
[ $? -ne 0 ] && has evidence/asan-gcc-repeat-oob.out 'heap-buffer-overflow' && has evidence/asan-gcc-repeat-oob.out 'WRITE of size 4' && has evidence/asan-gcc-repeat-oob.out 'frame.c:14397' && pass asan-gcc-repeated-oob-write || fail asan-gcc-repeated-oob-write

env ASAN_OPTIONS=detect_leaks=0 ./driver-asan dumps/dump-identity.txt >evidence/asan-gcc-identity.out 2>&1
[ $? -eq 0 ] && ! has evidence/asan-gcc-identity.out 'AddressSanitizer' && has evidence/asan-gcc-identity.out 'SINK_DONE' && pass asan-gcc-identity-clean || fail asan-gcc-identity-clean

env ASAN_OPTIONS=detect_leaks=0 ./driver-asan dumps/dump-repeat-inrange.txt >evidence/asan-gcc-repeat-inrange.out 2>&1
[ $? -eq 0 ] && ! has evidence/asan-gcc-repeat-inrange.out 'AddressSanitizer' && has evidence/asan-gcc-repeat-inrange.out 'PERM 0 0 2' && pass asan-gcc-vuln-accepts-duplicate || fail asan-gcc-vuln-accepts-duplicate

# --- fixed 9.6.0 validation control: reject before sink --------------------
for pair in 'oob asan-fixed-oob.out' 'repeat-oob asan-fixed-repeat-oob.out' 'repeat-inrange asan-fixed-repeat-inrange.out'; do
   set -- $pair
   env ASAN_OPTIONS=detect_leaks=0 ./driver-fixed "dumps/dump-$1.txt" >"evidence/$2" 2>&1
   rc=$?
   [ "$rc" -eq 0 ] && ! has "evidence/$2" 'AddressSanitizer' && has "evidence/$2" 'SINK_SKIPPED=1' && has "evidence/$2" 'AST_ERROR code=402 msg=astLoadFrame(Frame): Invalid axis permutation array.' && has "evidence/$2" 'should occur only once' && pass "fixed-rejects-$1" || fail "fixed-rejects-$1"
done

env ASAN_OPTIONS=detect_leaks=0 ./driver-fixed dumps/dump-identity.txt >evidence/asan-fixed-identity.out 2>&1
[ $? -eq 0 ] && ! has evidence/asan-fixed-identity.out 'AST_ERROR' && has evidence/asan-fixed-identity.out 'SINK_DONE' && pass fixed-identity-clean || fail fixed-identity-clean

env ASAN_OPTIONS=detect_leaks=0 ./driver-clang-fixed dumps/dump-oob.txt >evidence/asan-clang-fixed-oob.out 2>&1
[ $? -eq 0 ] && has evidence/asan-clang-fixed-oob.out 'SINK_SKIPPED=1' && ! has evidence/asan-clang-fixed-oob.out 'AddressSanitizer' && pass clang-fixed-rejects-oob || fail clang-fixed-rejects-oob

# --- GDB readback of chosen offsets ---------------------------------------
if command -v gdb >/dev/null 2>&1; then
   gdb -q -batch -x gdb-readback.cmd ./marker >evidence/gdb-readback.out 2>&1
   has evidence/gdb-readback.out 'GDB_AFTER_SINK naxes=3 perm0=8 perm1=1 perm2=2' && has evidence/gdb-readback.out '$2 = 0' && has evidence/gdb-readback.out '$3 = 1' && has evidence/gdb-readback.out '$4 = 2' && pass gdb-readback-offsets || fail gdb-readback-offsets
else
   fail gdb-readback-offsets
fi

# --- observed frames / offsets, as emitted by the compilers ---------------
{
   printf 'MECHANISM: dump prmN (1-based) -> zero-based perm; sink writes the axis index, not attacker bytes.\n'
   printf 'ATTACK: prm1=9 -> perm[0]=8 -> &invperm[8] = base+32; allocation is naxes*4 = 12 bytes.\n'
   printf 'GCC ASan report:\n'
   grep -E 'ERROR: AddressSanitizer|WRITE of size|#[0-9] |is located|allocated by|SUMMARY: AddressSanitizer' evidence/asan-gcc-oob.out
   printf 'CLANG ASan report:\n'
   grep -E 'ERROR: AddressSanitizer|WRITE of size|#[0-9] |is located|allocated by|SUMMARY: AddressSanitizer' evidence/asan-clang-oob.out
   printf 'GCC ASan repeated-index report:\n'
   grep -E 'ERROR: AddressSanitizer|WRITE of size|#[0-9] |is located|SUMMARY: AddressSanitizer' evidence/asan-gcc-repeat-oob.out
   printf 'Marker chosen writes:\n'
   grep 'MARKER_WRITE' evidence/marker-oob.out
   printf 'Marker repeated writes:\n'
   grep 'MARKER_WRITE' evidence/marker-repeat-oob.out
   printf 'GDB readback:\n'
   grep -E 'GDB_AFTER_SINK|^\$' evidence/gdb-readback.out
   printf 'Fixed control:\n'
   grep -E 'AST_ERROR|FIXED_CHECK|SINK_SKIPPED' evidence/asan-fixed-oob.out
} > evidence/observations.txt
[ -s evidence/observations.txt ] && pass recorded-observations || fail recorded-observations

emit "RUN_ALL_OK $P PASS / $F FAIL"
[ "$F" -eq 0 ]
