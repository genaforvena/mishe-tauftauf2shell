#!/bin/sh
# Self-contained replay of pinned OpenSC do_key_value() slices; no network.
set -eu
cd "$(dirname "$0")/.."
mkdir -p work evidence
sha256sum -c src/PINS.sha256 > evidence/pins.out
python3 harness/gen_cases.py > evidence/inputs.txt

CFLAGS='-std=gnu99 -g -O1 -fno-inline -fno-omit-frame-pointer -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0'
gcc $CFLAGS -fsanitize=address -DNO_OVERFLOW_READBACK -Iharness harness/driver.c -o work/asan-vuln
gcc $CFLAGS -fsanitize=address -DNO_OVERFLOW_READBACK -DUSE_FIXED -Iharness harness/driver.c -o work/asan-fixed
gcc $CFLAGS -fno-stack-protector -DSKIP_FREE -Iharness harness/driver.c -o work/plain-vuln
gcc $CFLAGS -fno-stack-protector -DUSE_FIXED -Iharness harness/driver.c -o work/plain-fixed

count=0
run_case () {
  name=$1; bin=$2; input=$3
  set +e
  ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:exitcode=1 "work/$bin" "harness/cases/$input" > "evidence/$name.out" 2>&1
  rc=$?
  set -e
  printf '%d\n' "$rc" > "evidence/$name.rc"
  printf '%s rc=%d\n' "$name" "$rc"
  count=$((count + 1))
}
expect_text () { grep -q "$2" "evidence/$1.out" || { echo "FAIL $1 missing $2"; exit 1; }; }
expect_absent () { ! grep -q "$2" "evidence/$1.out" || { echo "FAIL $1 unexpected $2"; exit 1; }; }
expect_rc () { [ "$(cat "evidence/$1.rc")" = "$2" ] || { echo "FAIL $1 rc"; exit 1; }; }

for n in 0 1 31 32; do
  run_case "asan-vuln-literal$n" asan-vuln "literal$n.key"
  expect_rc "asan-vuln-literal$n" 0
  expect_absent "asan-vuln-literal$n" 'ERROR: AddressSanitizer'
  run_case "asan-fixed-literal$n" asan-fixed "literal$n.key"
  expect_rc "asan-fixed-literal$n" 0
  expect_absent "asan-fixed-literal$n" 'ERROR: AddressSanitizer'
done
for n in 33 200; do
  run_case "asan-vuln-literal$n" asan-vuln "literal$n.key"
  expect_rc "asan-vuln-literal$n" 1
  expect_text "asan-vuln-literal$n" 'ERROR: AddressSanitizer: stack-buffer-overflow'
  expect_text "asan-vuln-literal$n" "WRITE of size $n"
  expect_text "asan-vuln-literal$n" 'slice_vuln.inc:12'
  run_case "asan-fixed-literal$n" asan-fixed "literal$n.key"
  expect_rc "asan-fixed-literal$n" 0
  expect_text "asan-fixed-literal$n" 'Key value too long'
  expect_absent "asan-fixed-literal$n" 'ERROR: AddressSanitizer'
done
run_case asan-vuln-hex32 asan-vuln hex32.key
expect_rc asan-vuln-hex32 0
expect_absent asan-vuln-hex32 'ERROR: AddressSanitizer'
run_case asan-vuln-hex33 asan-vuln hex33-invalid.key
expect_rc asan-vuln-hex33 0
expect_text asan-vuln-hex33 'RC=1 KEY_LEN=0'
expect_absent asan-vuln-hex32 'ERROR: AddressSanitizer'
run_case asan-fixed-hex32 asan-fixed hex32.key
expect_rc asan-fixed-hex32 0
expect_absent asan-fixed-hex32 'ERROR: AddressSanitizer'
run_case asan-fixed-hex33 asan-fixed hex33-invalid.key
expect_rc asan-fixed-hex33 0
expect_text asan-fixed-hex33 'RC=1 KEY_LEN=0'

for n in 0 1 31 32; do
  run_case "plain-vuln-literal$n" plain-vuln "literal$n.key"
  expect_rc "plain-vuln-literal$n" 0
  expect_text "plain-vuln-literal$n" "RC=0 KEY_LEN=$n"
  run_case "plain-fixed-literal$n" plain-fixed "literal$n.key"
  expect_rc "plain-fixed-literal$n" 0
  expect_text "plain-fixed-literal$n" "RC=0 KEY_LEN=$n"
done
run_case plain-vuln-literal33 plain-vuln literal33.key
expect_rc plain-vuln-literal33 0
expect_text plain-vuln-literal33 'RC=0 KEY_LEN=33 KEY_HEX=4142434445464748494a4b4c4d4e4f505152535455565758595a41424344454647'
run_case plain-fixed-literal33 plain-fixed literal33.key
expect_rc plain-fixed-literal33 0
expect_text plain-fixed-literal33 'RC=1 KEY_LEN=0'

printf 'RUN_ALL_OK %d/0\n' "$count"
