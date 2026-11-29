#!/bin/sh
# Full OpenSC parser replay; run build-real.sh first.
set -eu
cd "$(dirname "$0")/.."
mkdir -p evidence
count=0
run_case () {
  name=$1; bin=$2; input=$3; opts=$4
  set +e
  ASAN_OPTIONS="$opts" "work/$bin" "harness/cases/$input" > "evidence/real-$name.out" 2>&1
  rc=$?
  set -e
  printf '%d\n' "$rc" > "evidence/real-$name.rc"
  printf '%s rc=%d\n' "$name" "$rc"
  count=$((count + 1))
}
text () { grep -q "$2" "evidence/real-$1.out" || { echo "FAIL $1 missing $2"; exit 1; }; }
absent () { ! grep -q "$2" "evidence/real-$1.out" || { echo "FAIL $1 unexpected $2"; exit 1; }; }
rc_is () { [ "$(cat "evidence/real-$1.rc")" = "$2" ] || { echo "FAIL $1 rc"; exit 1; }; }
rc_nonzero () { [ "$(cat "evidence/real-$1.rc")" != 0 ] || { echo "FAIL $1 expected nonzero"; exit 1; }; }
A='detect_leaks=0:abort_on_error=0:exitcode=1'

for n in 0 1 31 32; do
  run_case "asan-vuln-literal$n" profile-vuln-asan "literal$n.profile" "$A"
  rc_is "asan-vuln-literal$n" 0
  absent "asan-vuln-literal$n" 'ERROR: AddressSanitizer'
  text "asan-vuln-literal$n" "PROCESS_RC=0"
  run_case "asan-fixed-literal$n" profile-fixed-asan "literal$n.profile" "$A"
  rc_is "asan-fixed-literal$n" 0
  absent "asan-fixed-literal$n" 'ERROR: AddressSanitizer'
  text "asan-fixed-literal$n" "PROCESS_RC=0"
done
for n in 33 200; do
  run_case "asan-vuln-literal$n" profile-vuln-asan "literal$n.profile" "$A"
  rc_is "asan-vuln-literal$n" 1
  text "asan-vuln-literal$n" 'ERROR: AddressSanitizer: stack-buffer-overflow'
  text "asan-vuln-literal$n" "WRITE of size $n"
  text "asan-vuln-literal$n" 'profile.c:990'
  run_case "asan-fixed-literal$n" profile-fixed-asan "literal$n.profile" "$A"
  rc_is "asan-fixed-literal$n" 0
  text "asan-fixed-literal$n" 'Key value too long'
  text "asan-fixed-literal$n" 'KEY_LEN=0'
  absent "asan-fixed-literal$n" 'ERROR: AddressSanitizer'
done
for variant in vuln fixed; do
  run_case "asan-$variant-hex32" "profile-$variant-asan" hex32.profile "$A"
  rc_is "asan-$variant-hex32" 0
  absent "asan-$variant-hex32" 'ERROR: AddressSanitizer'
  text "asan-$variant-hex32" 'PROCESS_RC=0'
  run_case "asan-$variant-hex33" "profile-$variant-asan" hex33-invalid.profile "$A"
  rc_is "asan-$variant-hex33" 0
  text "asan-$variant-hex33" 'Error parsing PIN/key'
  absent "asan-$variant-hex33" 'ERROR: AddressSanitizer'
done

run_case recover-vuln-literal33 profile-vuln-asan-recover literal33.profile \
  'detect_leaks=0:halt_on_error=0:abort_on_error=0'
rc_is recover-vuln-literal33 0
text recover-vuln-literal33 'WRITE of size 33'
text recover-vuln-literal33 'READ of size 33'
text recover-vuln-literal33 'heap-buffer-overflow'
text recover-vuln-literal33 '56-byte region'
text recover-vuln-literal33 'KEY_LEN=33'

set +e
PROFILE_SKIP_FREE=1 work/profile-vuln-plain harness/cases/literal33.profile > evidence/real-plain-vuln-literal33.out 2>&1
rc=$?
set -e
printf '%d\n' "$rc" > evidence/real-plain-vuln-literal33.rc
printf 'plain-vuln-literal33 rc=%d\n' "$rc"
count=$((count + 1))
rc_is plain-vuln-literal33 0
text plain-vuln-literal33 'PROCESS_RC=0'
text plain-vuln-literal33 'KEY_LEN=33 KEY_HEX=4142434445464748494a4b4c4d4e4f505152535455565758595a41424344454647'
run_case asan-fixed-literal33-control profile-fixed-asan literal33.profile "$A"
text asan-fixed-literal33-control 'Key value too long'

for n in 64 200; do
  set +e
  PROFILE_SKIP_FREE=1 work/profile-vuln-plain "harness/cases/literal$n.profile" > "evidence/real-plain-vuln-literal$n.out" 2>&1
  rc=$?
  set -e
  printf '%d\n' "$rc" > "evidence/real-plain-vuln-literal$n.rc"
  printf 'plain-vuln-literal%s rc=%d\n' "$n" "$rc"
  count=$((count + 1))
  rc_nonzero "plain-vuln-literal$n"
done

gdb -q -batch -ex 'break profile.c:999' \
  -ex 'run harness/cases/literal33.profile' \
  -ex 'watch *(unsigned char*)((char*)ai->key + 32)' \
  -ex 'continue' -ex 'bt 3' --args work/profile-vuln-plain \
  > evidence/real-gdb-heap-watch.out 2>&1
count=$((count + 1))
text gdb-heap-watch "New value = 71 'G'"
text gdb-heap-watch 'profile.c:999'

set +e
ASAN_OPTIONS=detect_leaks=0 work/build-vuln/src/tools/pkcs15-init -C -p literal33 \
  > evidence/real-cli-no-reader.out 2>&1
rc=$?
set -e
printf '%d\n' "$rc" > evidence/real-cli-no-reader.rc
printf 'cli-no-reader rc=%d\n' "$rc"
count=$((count + 1))
rc_is cli-no-reader 1
text cli-no-reader 'No smart card readers found.'

printf 'REAL_RUN_ALL_OK %d/0\n' "$count"
