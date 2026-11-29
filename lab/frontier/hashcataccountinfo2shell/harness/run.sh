#!/bin/sh
# Verbatim-slice harness for hashcat CVE-2026-42483 / module_13100.c.
# All builds are local; no network, no external target, no GPU backend.
set -eu

cd "$(dirname "$0")/.."
mkdir -p work evidence

sha256sum -c src/PINS.sha256 > evidence/pins.out
python3 harness/gen_slices.py > evidence/slices.txt
python3 harness/gen_input.py work > evidence/inputs.txt

CFLAGS="-std=gnu99 -g -O0 -fno-omit-frame-pointer"
gcc $CFLAGS -fsanitize=address -DPOISON_FIELD -Iharness harness/driver.c -o work/asan-vuln
gcc $CFLAGS -fsanitize=address -DPOISON_FIELD -DUSE_FIXED -Iharness harness/driver.c -o work/asan-fixed
gcc $CFLAGS -Iharness harness/driver.c -o work/plain-vuln
gcc $CFLAGS -DUSE_FIXED -Iharness harness/driver.c -o work/plain-fixed

count=0
run_case () {
  name=$1
  bin=$2
  input=$3
  set +e
  ASAN_OPTIONS=detect_leaks=0 "work/$bin" "work/$input" > "evidence/$name.out" 2>&1
  rc=$?
  set -e
  printf '%s rc=%d\n' "$name" "$rc"
  printf '%d' "$rc" > "evidence/$name.rc"
  count=$((count + 1))
}

expect_text () {
  if ! grep -q "$2" "evidence/$1.out"; then
    echo "FAIL $1 missing: $2"
    exit 1
  fi
}

expect_absent () {
  if grep -q "$2" "evidence/$1.out"; then
    echo "FAIL $1 unexpected: $2"
    exit 1
  fi
}

expect_rc_nonzero () {
  if [ "$(cat "evidence/$1.rc")" = 0 ]; then
    echo "FAIL $1 expected nonzero rc"
    exit 1
  fi
}

expect_rc_zero () {
  if [ "$(cat "evidence/$1.rc")" != 0 ]; then
    echo "FAIL $1 expected rc 0"
    exit 1
  fi
}

run_case asan-vuln-attack    asan-vuln  attack.hash
run_case asan-vuln-safe      asan-vuln  safe.hash
run_case asan-vuln-boundary  asan-vuln  boundary.hash
run_case asan-fixed-attack   asan-fixed attack.hash
run_case plain-vuln-attack   plain-vuln attack.hash
run_case plain-vuln-safe     plain-vuln safe.hash
run_case plain-fixed-attack  plain-fixed attack.hash

# R3: the memcpy at the pinned sink writes 3003 bytes past account_info[512].
expect_rc_nonzero asan-vuln-attack
expect_text asan-vuln-attack 'ERROR: AddressSanitizer: use-after-poison'
expect_text asan-vuln-attack 'WRITE of size 3003'
expect_text asan-vuln-attack 'slice_vuln.inc:149'
# ASan field boundary is poisoned only after the upstream struct memset;
# safe and boundary inputs must not reach it, and the fixed parser rejects.
expect_rc_zero asan-vuln-safe
expect_rc_zero asan-vuln-boundary
expect_absent asan-vuln-safe 'ERROR: AddressSanitizer'
expect_absent asan-vuln-boundary 'ERROR: AddressSanitizer'
expect_text asan-fixed-attack 'RC=-6'
expect_absent asan-fixed-attack 'ERROR: AddressSanitizer'

# R4: chosen hash-file bytes land past the 2048-byte field in the plain build.
expect_text plain-vuln-attack 'RC=0'
for offset in 2100 2200 2500 2992; do
  expect_text plain-vuln-attack "OFF_${offset}=4441424344414243"
done
expect_text plain-vuln-safe 'RC=0'
expect_text plain-fixed-attack 'RC=-6'

printf 'RUN_ALL_OK %d/0\n' "$count"
