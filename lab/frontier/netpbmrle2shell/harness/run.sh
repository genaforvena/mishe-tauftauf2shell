#!/usr/bin/env bash
# Replay: cd lab/frontier/netpbmrle2shell && bash harness/run.sh
set -u
cd "$(dirname "$0")/.."
PASS=0
FAIL=0
ok()   { PASS=$((PASS+1)); printf 'PASS %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$1"; }
check() { if [ "$2" -eq 0 ]; then ok "$1"; else bad "$1"; fi; }

sha256sum -c PINS.sha256 || exit 2
python3 harness/make_sgi.py || exit 2
python3 harness/extract.py || exit 2

for pair in 'vuln h-vuln-asan -fsanitize=address' \
            'fixed h-fixed-asan -fsanitize=address' \
            'vuln h-vuln-layout -DLAYOUT_PROBE -Wl,--wrap=free' \
            'fixed h-fixed-layout -DLAYOUT_PROBE -Wl,--wrap=free'; do
  set -- $pair
  if [ -n "${4:-}" ]; then
    cc -std=gnu11 -g -O1 "$3" "$4" -fno-omit-frame-pointer \
       -DPINNED_FN="\"fn-$1.inc\"" -Iharness harness/harness.c -o "harness/$2" || exit 3
  else
    cc -std=gnu11 -g -O1 "$3" -fno-omit-frame-pointer \
       -DPINNED_FN="\"fn-$1.inc\"" -Iharness harness/harness.c -o "harness/$2" || exit 3
  fi
done

ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 \
  ./harness/h-vuln-asan evidence/attack.sgi > evidence/vuln-asan-attack.out 2>&1
rc=$?
grep -q 'AddressSanitizer: heap-buffer-overflow' evidence/vuln-asan-attack.out && \
grep -q 'WRITE of size 2' evidence/vuln-asan-attack.out && \
grep -q 'fn-vuln.inc:' evidence/vuln-asan-attack.out && [ "$rc" -ne 0 ]
check "vuln ASan WRITE via pinned readChannels" "$?"

ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 \
  ./harness/h-vuln-asan evidence/safe.sgi > evidence/vuln-asan-safe.out 2>&1
rc=$?
! grep -q 'ERROR: AddressSanitizer' evidence/vuln-asan-safe.out && [ "$rc" -eq 0 ]
check "vuln ASan safe length=10 clean" "$?"

ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 \
  ./harness/h-fixed-asan evidence/attack.sgi > evidence/fixed-asan-attack.out 2>&1
rc=$?
! grep -q 'ERROR: AddressSanitizer' evidence/fixed-asan-attack.out && [ "$rc" -eq 0 ]
check "fixed r5317 attack clean" "$?"

./harness/h-vuln-layout evidence/attack.sgi > evidence/vuln-layout-attack.out 2>&1
rc=$?
[ "$rc" -eq 0 ] && grep -q 'CHOSEN_BYTES_AT_PLANTED_OFFSET=YES' evidence/vuln-layout-attack.out
check "vuln chosen 0x44 bytes past WORSTCOMPR capacity" "$?"

./harness/h-fixed-layout evidence/attack.sgi > evidence/fixed-layout-attack.out 2>&1
rc=$?
[ "$rc" -eq 0 ] && grep -q 'CHOSEN_BYTES_AT_PLANTED_OFFSET=NO' evidence/fixed-layout-attack.out
check "fixed no chosen bytes past pinned buffer" "$?"

./harness/h-vuln-layout evidence/safe.sgi > evidence/vuln-layout-safe.out 2>&1
rc=$?
[ "$rc" -eq 0 ] && grep -q 'CHOSEN_BYTES_AT_PLANTED_OFFSET=NO' evidence/vuln-layout-safe.out
check "vuln safe length no chosen-byte overrun" "$?"

printf 'RUN_ALL_OK %d PASS / %d FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
