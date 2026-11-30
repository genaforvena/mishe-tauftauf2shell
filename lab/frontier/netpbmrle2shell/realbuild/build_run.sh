#!/usr/bin/env bash
# Replay: cd lab/frontier/netpbmrle2shell && bash realbuild/build_run.sh
# Compiles the pinned sgitopnm source files VERBATIM against minimal netpbm
# API stubs, then drives them with the real crafted SGI files at a real main().
set -u
cd "$(dirname "$0")/.."

sha256sum -c PINS.sha256 || exit 2
python3 harness/make_sgi.py >/dev/null || exit 2
S=realbuild/stubs
mkdir -p realbuild/out

cc -std=gnu11 -g -O1 -fno-omit-frame-pointer -fsanitize=address \
   -I"$S" pins/sgitopnm-r5316.c "$S/stubs.c" \
   -o realbuild/out/sgitopnm-r5316-asan || exit 3
cc -std=gnu11 -g -O1 -fno-omit-frame-pointer -fsanitize=address \
   -I"$S" pins/sgitopnm-r5317.c "$S/stubs.c" \
   -o realbuild/out/sgitopnm-r5317-asan || exit 3
cc -std=gnu11 -g -O1 -fno-omit-frame-pointer -DLAYOUT_PROBE -Wl,--wrap=free \
   -I"$S" pins/sgitopnm-r5316.c "$S/stubs.c" \
   -o realbuild/out/sgitopnm-r5316-layout || exit 3
cc -std=gnu11 -g -O1 -fno-omit-frame-pointer -DLAYOUT_PROBE -Wl,--wrap=free \
   -I"$S" pins/sgitopnm-r5317.c "$S/stubs.c" \
   -o realbuild/out/sgitopnm-r5317-layout || exit 3

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf 'PASS %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$1"; }
check() { if [ "$2" -eq 0 ]; then ok "$1"; else bad "$1"; fi; }
run() { # binary input outputfile
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 \
    "$1" "$2" > "realbuild/out/$3" 2>&1
  echo $?
}

rc=$(run ./realbuild/out/sgitopnm-r5316-asan evidence/attack.sgi vuln-asan-attack.out)
grep -q 'AddressSanitizer: heap-buffer-overflow' realbuild/out/vuln-asan-attack.out && \
grep -q 'WRITE of size 2' realbuild/out/vuln-asan-attack.out && \
grep -q 'in readChannels' realbuild/out/vuln-asan-attack.out && [ "$rc" -ne 0 ]
check "real-main r5316 ASan WRITE in readChannels" "$?"

rc=$(run ./realbuild/out/sgitopnm-r5316-asan evidence/safe.sgi vuln-asan-safe.out)
! grep -q 'ERROR: AddressSanitizer' realbuild/out/vuln-asan-safe.out && [ "$rc" -eq 0 ]
check "real-main r5316 safe length=10 clean" "$?"

rc=$(run ./realbuild/out/sgitopnm-r5317-asan evidence/attack.sgi fixed-asan-attack.out)
! grep -q 'ERROR: AddressSanitizer' realbuild/out/fixed-asan-attack.out && [ "$rc" -eq 0 ]
check "real-main r5317 attack clean" "$?"

# Layout build: the overflow also corrupts the top chunk, so a later malloc()
# in imageToPnm aborts; the dump is on unbuffered stderr before that.  Only the
# dump content is evidence here, not the process exit status.
rc=$(run ./realbuild/out/sgitopnm-r5316-layout evidence/attack.sgi vuln-layout-attack.out)
grep -q 'CHOSEN_BYTES_PAST_CAPACITY=1014' realbuild/out/vuln-layout-attack.out && \
grep -q 'VICTIM image\[iindex\] line=392' realbuild/out/vuln-layout-attack.out
check "real-main natural victim image[0] overwritten" "$?"

rc=$(run ./realbuild/out/sgitopnm-r5317-layout evidence/attack.sgi fixed-layout-attack.out)
[ "$rc" -eq 0 ] && grep -q 'CHOSEN_BYTES_PAST_CAPACITY=0' realbuild/out/fixed-layout-attack.out
check "real-main r5317 no chosen bytes" "$?"

rc=$(run ./realbuild/out/sgitopnm-r5316-layout evidence/safe.sgi vuln-layout-safe.out)
[ "$rc" -eq 0 ] && grep -q 'CHOSEN_BYTES_PAST_CAPACITY=0' realbuild/out/vuln-layout-safe.out
check "real-main safe length no chosen bytes" "$?"

printf 'REAL_MAIN_RUN_ALL_OK %d PASS / %d FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
