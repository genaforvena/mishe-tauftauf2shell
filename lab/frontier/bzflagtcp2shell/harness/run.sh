#!/usr/bin/env bash
# Replay: cd lab/frontier/bzflagtcp2shell && bash harness/run.sh
set -u
cd "$(dirname "$0")/.."
PASS=0
FAIL=0
ok()   { PASS=$((PASS+1)); printf 'PASS %s\n' "$1"; }
bad()  { FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$1"; }
check() { if [ "$2" -eq 0 ]; then ok "$1"; else bad "$1"; fi; }

# Provision the two public tag archives if a clean checkout lacks them.
if [ ! -f src/bzflag-2.4.30/src/game/NetHandler.cxx ]; then
  mkdir -p pins src
  for tag in v2.4.30 v2.4.32; do
    curl -fsSL -o "pins/$tag.tar.gz" \
      "https://github.com/BZFlag-Dev/bzflag/archive/refs/tags/$tag.tar.gz" || exit 2
    tar xzf "pins/$tag.tar.gz" -C src || exit 2
  done
  curl -fsSL -o pins/fix-8e501d6.patch \
    https://github.com/BZFlag-Dev/bzflag/commit/8e501d685aef549090b363260979a4eb93484ea1.patch || exit 2
fi
sha256sum -c PINS.sha256 || exit 2

python3 harness/extract.py || exit 2
for pair in 'vuln h-vuln-asan -fsanitize=address' \
            'fixed h-fixed-asan -fsanitize=address' \
            'vuln h-vuln-plain -U_FORTIFY_SOURCE' \
            'fixed h-fixed-plain -U_FORTIFY_SOURCE'; do
  set -- $pair
  g++ -std=c++11 -g -O1 "$3" -fno-omit-frame-pointer -pthread \
      -DFN_INC="\"fn-$1.inc\"" -Iharness harness/harness.cpp -o "harness/$2" || exit 3
done

ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 \
  ./harness/h-vuln-asan asan write > evidence/vuln-asan-write.out 2>&1
rc=$?
grep -q 'AddressSanitizer: heap-buffer-overflow' evidence/vuln-asan-write.out && \
grep -q 'WRITE of size' evidence/vuln-asan-write.out && \
grep -q 'fn-vuln.inc:66' evidence/vuln-asan-write.out && [ "$rc" -ne 0 ]
check "vuln ASan WRITE via pinned receive()" "$?"

ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 \
  ./harness/h-vuln-asan asan safe > evidence/vuln-asan-safe.out 2>&1
rc=$?
! grep -q 'ERROR: AddressSanitizer' evidence/vuln-asan-safe.out && [ "$rc" -eq 0 ]
check "vuln safe len=1020 clean" "$?"

ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 \
  ./harness/h-fixed-asan asan write > evidence/fixed-asan-write.out 2>&1
rc=$?
! grep -q 'ERROR: AddressSanitizer' evidence/fixed-asan-write.out && [ "$rc" -eq 0 ]
check "fixed 2.4.32 rejects len=1024" "$?"

./harness/h-vuln-plain plain write > evidence/vuln-plain-write.out 2>&1
rc=$?
[ "$rc" -eq 0 ] && grep -q 'CHOSEN_BYTES_AT_PLANTED_OFFSET=YES' evidence/vuln-plain-write.out
check "vuln plain chosen bytes at tcpmsg-16" "$?"

./harness/h-fixed-plain plain write > evidence/fixed-plain-write.out 2>&1
rc=$?
[ "$rc" -eq 0 ] && grep -q 'CHOSEN_BYTES_AT_PLANTED_OFFSET=NO' evidence/fixed-plain-write.out
check "fixed plain no chosen-byte write" "$?"

printf 'RUN_ALL_OK %d PASS / %d FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
