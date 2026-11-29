#!/bin/sh
# Replay the avrcpplayerattrs2shell lane. Pinned upstream function slices only;
# no sockets, no external systems, no Bluetooth hardware.
set -eu
cd "$(dirname "$0")"
mkdir -p evidence

(cd ../src && sha256sum -c PINS.sha256) > evidence/pins.out
python3 verify_slice.py > evidence/slice-verbatim.out

gcc -std=gnu11 -g -O0 -fno-omit-frame-pointer -fno-stack-protector \
  -fsanitize=address -o asan-vuln driver.c
gcc -std=gnu11 -g -O0 -fno-omit-frame-pointer -fno-stack-protector \
  -fsanitize=address -DFIXED_SLICE -o asan-fixed driver.c
gcc -std=gnu11 -g -O0 -fno-omit-frame-pointer -fno-stack-protector \
  -o plain-vuln driver.c
gcc -std=gnu11 -g -O0 -fno-omit-frame-pointer -fno-stack-protector \
  -DFIXED_SLICE -o plain-fixed driver.c
sha256sum asan-vuln asan-fixed plain-vuln plain-fixed > evidence/binaries.sha256

A="ASAN_OPTIONS=detect_leaks=0:abort_on_error=0"
case_run() {
  bin=$1; tag=$2; shift 2
  set +e
  # shellcheck disable=SC2086
  env $A "./$bin" "$@" > "evidence/$tag.out" 2>&1
  echo $? > "evidence/$tag.rc"
  set -e
}

case_run asan-vuln asan-vuln-rsp-255 rsp 255
case_run asan-vuln asan-vuln-sink2 sink2
case_run asan-vuln asan-vuln-safe rsp 4
case_run asan-vuln asan-vuln-invalid invalid 255
case_run asan-fixed asan-fixed-rsp-255 rsp 255
case_run plain-vuln plain-vuln-sink2 sink2
case_run plain-vuln plain-vuln-rsp-255 rsp 255
case_run plain-fixed plain-fixed-rsp-255 rsp 255

gdb -q -batch -x gdb-first.cmd ./plain-vuln > evidence/gdb-first.out 2>&1 || true
gdb -q -batch -x gdb-sink2.cmd ./plain-vuln > evidence/gdb-sink2.out 2>&1 || true

pass=0
fail=0
expect() {
  desc=$1; file=$2; pattern=$3
  if grep -Fq "$pattern" "$file"; then
    pass=$((pass + 1)); echo "PASS $desc"
  else
    fail=$((fail + 1)); echo "FAIL $desc (missing: $pattern)"
  fi
}
expect_not() {
  desc=$1; file=$2; pattern=$3
  if grep -Fq "$pattern" "$file"; then
    fail=$((fail + 1)); echo "FAIL $desc (unexpected: $pattern)"
  else
    pass=$((pass + 1)); echo "PASS $desc"
  fi
}

expect "four pinned sources" evidence/pins.out "avrcp-v587.c: OK"
expect "fix commit source pinned" evidence/pins.out "avrcp-fixcommit.c: OK"
expect "vulnerable slice verbatim" evidence/slice-verbatim.out "SLICE_VERBATIM VULN-v5.87"
expect "fixed slice verbatim" evidence/slice-verbatim.out "SLICE_VERBATIM FIXED-b21c216d"
expect "first sink ASan stack overflow" evidence/asan-vuln-rsp-255.out "AddressSanitizer: stack-buffer-overflow"
expect "first sink WRITE-1" evidence/asan-vuln-rsp-255.out "WRITE of size 1"
expect "first sink real parser frame" evidence/asan-vuln-rsp-255.out "avrcp_list_player_attributes_rsp"
expect "attrs[4] object" evidence/asan-vuln-rsp-255.out "'attrs' (line 30)"
expect "second sink WRITE-255" evidence/asan-vuln-sink2.out "WRITE of size 255"
expect "second sink real function frame" evidence/asan-vuln-sink2.out "avrcp_get_current_player_value"
expect "buf[12] object" evidence/asan-vuln-sink2.out "'buf' (line 6)"
expect_not "safe 4 clean under ASan" evidence/asan-vuln-safe.out "AddressSanitizer"
expect "safe 4 count observed" evidence/asan-vuln-safe.out "CAPTURED_COUNT_BYTE=0x04"
expect "safe 4 accepted bytes" evidence/asan-vuln-safe.out "CAPTURED_BYTES params1_4=01020304"
expect_not "invalid-attribute reply clean" evidence/asan-vuln-invalid.out "AddressSanitizer"
expect "invalid bytes filtered" evidence/asan-vuln-invalid.out "CAPTURED_COUNT_BYTE=0x00"
expect_not "fixed parser clean under ASan" evidence/asan-fixed-rsp-255.out "AddressSanitizer"
expect "fixed clamps count to 4" evidence/asan-fixed-rsp-255.out "CAPTURED_COUNT_BYTE=0x04"
expect "fixed clamps bytes to first four" evidence/asan-fixed-rsp-255.out "CAPTURED_BYTES params1_4=01020304"
expect "plain second sink chosen bytes past buf" evidence/plain-vuln-sink2.out "CAPTURED_BYTES params1_4=01020304 oob_12_19=0102030401020304"
expect "plain second sink chosen count" evidence/plain-vuln-sink2.out "params0=0xff"
expect "plain first sink faults without ASan" evidence/plain-vuln-rsp-255.rc "139"
expect "plain fixed parses 255 cleanly" evidence/plain-fixed-rsp-255.out "CAPTURED_COUNT_BYTE=0x04"
expect "GDB first sink stopped" evidence/gdb-first.out "STOPPED_AT_FIRST_SINK_AFTER_5_WRITES"
expect "GDB first sink OOB readback" evidence/gdb-first.out "FIRST_SINK_OOB_4_15"
expect "GDB first sink chosen byte" evidence/gdb-first.out "0x01"
expect "GDB second sink stopped" evidence/gdb-sink2.out "STOPPED_AT_SEND_AFTER_MEMCPY"
expect "GDB second sink OOB readback" evidence/gdb-sink2.out "SECOND_SINK_OOB_12_23"
expect "GDB second sink chosen count byte" evidence/gdb-sink2.out "COUNT_BYTE"
expect "GDB second sink pattern-derived return slot" evidence/gdb-sink2.out "0x0201040302010403"

if [ "$fail" -eq 0 ]; then
  echo "RUN_ALL_OK $pass/0"
else
  echo "RUN_FAILED $pass/$fail"
fi
[ "$fail" -eq 0 ]
