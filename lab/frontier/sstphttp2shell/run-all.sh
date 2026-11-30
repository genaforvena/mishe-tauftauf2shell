#!/bin/sh
# sstphttp2shell replay runner. All paths relative to this directory.
# Offline: pinned source blobs/tarballs local. Wire only to 127.0.0.1:8443.
set -u
cd "$(dirname "$0")" || exit 2
mkdir -p evidence

PASS=0
FAIL=0
check() {
  name=$1; expected=$2; actual=$3
  if [ "$expected" = "$actual" ]; then
    echo "PASS $name: $actual"; PASS=$((PASS + 1))
  else
    echo "FAIL $name: expected [$expected] got [$actual]"; FAIL=$((FAIL + 1))
  fi
}
count() { printf '%s\n' "$1" | grep -c "$2"; }
run() {
  tag=$1; shift
  "$@" > "evidence/$tag.log" 2>&1
  printf '%s\n' "$?" > "evidence/$tag.rc"
}
rc_of() { cat "evidence/$1.rc"; }
log() { cat "evidence/$1.log"; }

# --- builds and pins -------------------------------------------------------
run build sh build.sh
check BUILD_TOOLCHAIN 1 "$(count "$(log build)" 'BUILD_OK cc=gcc clang=present')"
check GEN_VERBATIM 1 "$(count "$(log build)" 'GEN_OK vuln_lines=21:71 fixed_lines=21:73')"
check PIN_FIXED_BLOB 1 "$(sha256sum sstp-buff.c.pinned-fixed | grep -c '^06d46d98c211d605c66f2f566daba57b675fd5560fbdc41c3f2e4bfb718e7dfb')"
check PIN_VULN_ARCHIVE 1 "$(sha256sum sstp-client-1.0.20-dd243124.tar.gz | grep -c '^dd08cbaf51b6fa5bc633912e5a2124a9f57872d573f928815711c8b312023c2e')"
check PIN_FIX_ARCHIVE 1 "$(sha256sum sstp-client-fix-289866a4.tar.gz | grep -c '^d2a5517acb6e5c00547eb63b209ae3fc29985a8b98cd43c5a5dd464ed5367de4')"

# --- R1/R2/R3: verbatim sink, 9 crafted headers, both toolchains ----------
for cc in gcc clang; do
  run "asan-$cc" "./bin/vuln-$cc-asan" asan
  check "ASAN_${cc}_RC" 1 "$(rc_of "asan-$cc")"
  check "ASAN_${cc}_CLASS" 1 "$(count "$(log "asan-$cc")" 'ERROR: AddressSanitizer: stack-buffer-overflow')"
  check "ASAN_${cc}_WRITE" 1 "$(count "$(log "asan-$cc")" 'WRITE of size 129')"
  check "ASAN_${cc}_SITE" 1 "$(count "$(log "asan-$cc")" 'sstp_http_get .*sstp-buff.c:46')"
  check "ASAN_${cc}_ACCOUNT" 1 "$(count "$(log "asan-$cc")" 'array_slots=7 slot_bytes=160 first_oob_offset=1120')"
done

# --- controls on the vulnerable function: short response is clean ---------
run vuln-safe ./bin/vuln-gcc-asan safe
check VULN_SAFE_RC 0 "$(rc_of vuln-safe)"
check VULN_SAFE_CLEAN 0 "$(count "$(log vuln-safe)" 'ERROR: AddressSanitizer')"
check VULN_SAFE_COUNT 1 "$(count "$(log vuln-safe)" 'status=0 code=200 count=1')"

# --- R4: attacker-chosen bytes at chosen offsets past capacity ------------
run plain ./bin/vuln-gcc-plain plain
check PLAIN_RC 0 "$(rc_of plain)"
check PLAIN_OFFSETS 1 "$(count "$(log plain)" 'chosen_offsets name7=1120 value7=1152 name8=1280 value8=1312')"
check PLAIN_CHOSEN 1 "$(count "$(log plain)" 'chosen_match name7=1 value7=1 canary8_intact=0')"
check PLAIN_NAME7 1 "$(count "$(log plain)" 'array7_name=48303700')"

# --- upstream fix control: bounds check + %31/%127 widths -----------------
run fixed-asan ./bin/fixed-gcc-asan asan
check FIXED_ASAN_RC 0 "$(rc_of fixed-asan)"
check FIXED_ASAN_CLEAN 0 "$(count "$(log fixed-asan)" 'ERROR: AddressSanitizer')"
check FIXED_COUNT 1 "$(count "$(log fixed-asan)" 'status=0 code=200 count=7')"
run fixed-plain ./bin/fixed-gcc-plain fixedplain
check FIXED_PLAIN_RC 0 "$(rc_of fixed-plain)"
check FIXED_PLAIN_CANARY 1 "$(count "$(log fixed-plain)" 'chosen_match name7=0 value7=0 canary8_intact=1')"

# --- real loopback wire: full sstpc client, crafted TLS response ----------
run wire-build sh wire-build.sh
check WIRE_BUILD 1 "$(count "$(log wire-build)" 'WIRE_BUILD_OK')"
run wire-vuln sh wire-run.sh wire-vuln vuln 9 128
check WIRE_VULN_CLASS 1 "$(count "$(log wire-vuln)" 'ERROR: AddressSanitizer: stack-buffer-overflow')"
check WIRE_VULN_WRITE 1 "$(count "$(log wire-vuln)" 'WRITE of size 129')"
check WIRE_VULN_SINK 1 "$(count "$(log wire-vuln)" 'sstp_http_get .*src/sstp-buff.c:46')"
check WIRE_VULN_CALLER 1 "$(count "$(log wire-vuln)" 'sstp_recv_hello_complete .*src/sstp-http.c:157')"
check WIRE_VULN_ARRAY 1 "$(count "$(log wire-vuln)" "'array' (line 141) <== Memory access at offset 1184 overflows this variable")"
run wire-fixed sh wire-run.sh wire-fixed fixed 9 128
check WIRE_FIXED_ASAN 0 "$(count "$(log wire-fixed)" 'ERROR: AddressSanitizer')"
run wire-safe sh wire-run.sh wire-safe vuln 1 8
check WIRE_SAFE_ASAN 0 "$(count "$(log wire-safe)" 'ERROR: AddressSanitizer')"
check WIRE_SRV_REQ 1 "$(count "$(log wire-vuln-server)" 'wire_srv_req bytes=17[0-9]')"
# --- GDB readback of chosen bytes in the LIVE client frame ----------------
run gdb-build sh gdb-build.sh
check GDB_BUILD 1 "$(count "$(log gdb-build)" 'GDB_BUILD_OK')"
run gdb-readback sh gdb-run.sh
check GDB_BREAKPOINT 1 "$(count "$(log gdb-readback)" 'Breakpoint 1, sstp_recv_hello_complete')"
check GDB_FRAME 1 "$(count "$(log gdb-readback)" 'GDB_FRAME code=200 array=0x[0-9a-f]* sizeof_array=1120')"
check GDB_CHOSEN_NAME7 1 "$(count "$(log gdb-readback)" '0x48.0x30.0x37.0x00')"
check GDB_CHOSEN_VALUE7 2 "$(count "$(log gdb-readback)" '0x47.0x48.0x49.0x4a')"
check GDB_CHOSEN_NAME8 1 "$(count "$(log gdb-readback)" '0x48.0x30.0x38.0x00')"
echo "RUN_ALL_OK $PASS PASS / $FAIL FAIL"
[ "$FAIL" -eq 0 ]
