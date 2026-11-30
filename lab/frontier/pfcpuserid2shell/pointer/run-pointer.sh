#!/bin/sh
# Replayable pointer-slot experiment for CVE-2026-138051.
# Regenerates byte-exact vendor slices from the SAME pinned sources used by
# harness/run.sh, then builds plain -no-pie vulnerable and local-guard drivers.
# No network, no live service, no external system contacted.
set -u
D=$(dirname "$0")
cd "$D" || exit 1
mkdir -p slices evidence
: > evidence/pointer-run.log

V=../src/pinned
H244=$V/3gpp_29.244.hpp
H274=$V/3gpp_29.274.h

# Byte-exact vendor slices (identical sed ranges to harness/run.sh).
sed -n '373,474p' "$H274"  > slices/imsi-vuln.inc
sed -n '717,798p' "$H274"  > slices/msisdn-vuln.inc
sed -n '8449,8644p' "$H244" > slices/user-id-vuln.inc
awk '{
  print;
  if ($0 ~ /is\.read\(reinterpret_cast<char\*>\(&length_of_imsi\), sizeof\(length_of_imsi\)\);/)
    print "      if (length_of_imsi > sizeof(imsi.u1.b)) length_of_imsi = sizeof(imsi.u1.b); // LOCAL GUARD";
}' slices/user-id-vuln.inc > slices/user-id-fixed.inc
printf '#line 373 "3gpp_29.274.h"\n'   > slices/imsi.wrapped.inc
cat slices/imsi-vuln.inc              >> slices/imsi.wrapped.inc
printf '#line 717 "3gpp_29.274.h"\n'   > slices/msisdn.wrapped.inc
cat slices/msisdn-vuln.inc            >> slices/msisdn.wrapped.inc
printf '#line 8449 "3gpp_29.244.hpp"\n' > slices/user-id.wrapped.inc
cat slices/user-id-vuln.inc           >> slices/user-id.wrapped.inc
printf '#line 8449 "3gpp_29.244.hpp"\n' > slices/user-id-fixed.wrapped.inc
cat slices/user-id-fixed.inc          >> slices/user-id-fixed.wrapped.inc


check_pin() { # label file expected-sha
  actual=$(sha256sum "$2" | cut -d' ' -f1)
  if [ "$actual" = "$3" ]; then echo "PASS $1" | tee -a evidence/pointer-run.log
  else echo "FAIL $1 expected=$3 got=$actual" | tee -a evidence/pointer-run.log; fi
}
check_pin pin-user-id-vuln slices/user-id-vuln.inc 60c00cc77668824fccdd524b75fc6564ada2a579aba110aaa369bc9e3fb6fc1b
check_pin pin-user-id-fixed slices/user-id-fixed.inc dd8af50d82ee56881aa378e8cbdb2f9dab11968b475e6feead710a5b91726fe3
check_pin pin-driver driver-ptr.cpp 1fdd0444cbd39dccfad2a0b580c3e08a153d4a925abcd42ee74f119985887e8b
echo "SLICE_SHA $(sha256sum slices/user-id-vuln.inc | cut -d' ' -f1)" | tee -a evidence/pointer-run.log
echo "SLICE_FIXED_SHA $(sha256sum slices/user-id-fixed.inc | cut -d' ' -f1)" | tee -a evidence/pointer-run.log

CFLAGS='-g -O0 -fno-omit-frame-pointer -no-pie -I.'
cp slices/user-id.wrapped.inc slices/user-id-active.inc
g++ $CFLAGS -o driver-ptr driver-ptr.cpp 2>evidence/build-pointer.log \
  && echo "BUILD_OK $(g++ --version | sed -n 1p)" || { echo "BUILD_FAIL"; exit 1; }
cp slices/user-id-fixed.wrapped.inc slices/user-id-active.inc
g++ $CFLAGS -o driver-ptr-fixed driver-ptr.cpp 2>evidence/build-fixed.log \
  && echo "BUILD_FIXED_OK" || { echo "BUILD_FIXED_FAIL"; exit 1; }

run() { # label binary mode
  label=$1; bin=$2; mode=$3
  ./$bin "$mode" > "evidence/$label.out" 2>&1
  rc=$?
  printf '%s RC %s\n' "$label" "$rc" | tee -a evidence/pointer-run.log
  cat "evidence/$label.out"
}
run layout      driver-ptr       layout
run ww          driver-ptr       ww
run ww-b        driver-ptr       ww-b
run safe        driver-ptr       safe
run ww-raw      driver-ptr       ww-raw
run fixed-ww    driver-ptr-fixed ww
run loop       driver-ptr       loop

echo "POINTER_RUN_DONE"
