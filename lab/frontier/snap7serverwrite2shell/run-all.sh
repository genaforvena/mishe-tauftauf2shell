#!/bin/sh
# snap7serverwrite2shell replay runner. All paths relative to this directory.
# Offline: pinned blobs and tarball are local. Traffic only to 127.0.0.1:1102.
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
  r=$?
  printf '%s\n' "$r" > "evidence/$tag.rc"
}
rc_of() { cat "evidence/$1.rc"; }
log() { cat "evidence/$1.log"; }

# --- build and pins -------------------------------------------------------
run build sh build.sh
check BUILD_TOOLCHAIN 1 "$(count "$(log build)" 'BUILD_OK gcc=bin/vuln-gpp')"
run wire-build sh wire-build.sh
check WIRE_BUILD 1 "$(count "$(log wire-build)" 'WIRE_BUILD_OK')"
check PIN_TARBALL 1 "$(sha256sum snap7-30f37da.tar.gz | grep -c '^2840d50a833d928e5175b8ccc5383fae0fcc3e826c07e60b2b4190a30c613c36')"
check PIN_SINK_BLOB 1 "$(sha256sum s7_server.cpp.pinned | grep -c '^69f1cdf9199442da7bb588fceb05226ed614f2b86199d21cd86d0afe4f1b350f')"
check PIN_TYPES_BLOB 1 "$(sha256sum src/s7_types.h.pinned | grep -c '^bee4013a518284a3199b662b275a683168426cac00708233595068b0b1388987')"
check GEN_VERBATIM 1 "$(count "$(log build)" 'GEN_OK function_lines=715:777 clamp_lines=516:517')"
check GEN_FUNC_HASH 1 "$(count "$(log build)" '^7e321c668b237befb8699d31a8bbd3ee726e1858b5eb4b3614bdd327610eed3b')"
check GEN_DERIVED_PATCH_HASH 1 "$(count "$(log build)" '^c194d055a55b74499452f157981255e0441ac60a2f306ecdeacc480ffaccba3c')"

# --- R1/R2/R3: verbatim sink, claimed 12-byte PDU, both toolchains --------
run gcc-asan ./bin/vuln-gpp asan
check GCC_ASAN_RC 1 "$(rc_of gcc-asan)"
check GCC_ASAN_CLASS 1 "$(count "$(log gcc-asan)" 'ERROR: AddressSanitizer: stack-buffer-overflow')"
check GCC_ASAN_WRITE8 1 "$(count "$(log gcc-asan)" 'WRITE of size 8')"
check GCC_ASAN_SITE 2 "$(count "$(log gcc-asan)" 's7_server.cpp:738')"
check GCC_ASAN_ARRAY 1 "$(count "$(log gcc-asan)" "'ReqData' (line 718) <== Memory access at offset 224 overflows this variable")"
check GCC_WIRE_ACCOUNT 1 "$(count "$(log gcc-asan)" 'wire_items=255 maxvars=20 ptr_slot_bytes=8')"
check GCC_OOB_ACCOUNT 1 "$(count "$(log gcc-asan)" 'accounting first_oob_index=20 overflow_slots=235 overflow_bytes=1880')"
check GCC_CLAIMED_PDU 1 "$(count "$(log gcc-asan)" 'claimed_pdu=3201000000010002000005ff')"

run clang-asan ./bin/vuln-clangpp asan
check CLANG_ASAN_RC 1 "$(rc_of clang-asan)"
check CLANG_ASAN_CLASS 1 "$(count "$(log clang-asan)" 'ERROR: AddressSanitizer: stack-buffer-overflow')"
check CLANG_ASAN_WRITE8 1 "$(count "$(log clang-asan)" 'WRITE of size 8')"
check CLANG_ASAN_SITE 2 "$(count "$(log clang-asan)" 's7_server.cpp:738')"
check CLANG_ASAN_ARRAY 1 "$(count "$(log clang-asan)" "'ReqData' (line 718)")"
check CLANG_WIRE_ACCOUNT 1 "$(count "$(log clang-asan)" 'wire_items=255 maxvars=20 ptr_slot_bytes=8')"

# --- real loopback wire path (pinned server, raw RFC1006/COTP client) -----
run wire-real timeout 20 ./work/wire-probe
check WIRE_RC 1 "$(rc_of wire-real)"
check WIRE_SRV_START 1 "$(count "$(log wire-real)" 'srv_start rc=0')"
check WIRE_CONNECT 1 "$(count "$(log wire-real)" 'tcp_connect rc=0')"
check WIRE_SENT 1 "$(count "$(log wire-real)" 'wire_sent bytes=19')"
check WIRE_PDU 1 "$(count "$(log wire-real)" 'wire_pdu=0300001302f0803201000000010002000005ff')"
check WIRE_ASAN_WRITE8 1 "$(count "$(log wire-real)" 'WRITE of size 8')"
check WIRE_ASAN_SINK 2 "$(count "$(log wire-real)" 's7_server.cpp:738')"
check WIRE_ASAN_DISPATCH 1 "$(count "$(log wire-real)" 's7_server.cpp:208')"
check WIRE_ASAN_ENTRY 1 "$(count "$(log wire-real)" 's7_server.cpp:179')"

# --- safe counts on the vulnerable function ------------------------------
run vuln-safe ./bin/vuln-gpp safe
check VULN_SAFE_RC 0 "$(rc_of vuln-safe)"
check VULN_SAFE_CLEAN 0 "$(count "$(log vuln-safe)" 'ERROR: AddressSanitizer')"
check VULN_SAFE_COUNT 1 "$(count "$(log vuln-safe)" 'wire_items=1 maxvars=20 ptr_slot_bytes=8')"
run vuln-count20 ./bin/vuln-gpp count20
check VULN_COUNT20_RC 0 "$(rc_of vuln-count20)"
check VULN_COUNT20_CLEAN 0 "$(count "$(log vuln-count20)" 'ERROR: AddressSanitizer')"
check VULN_COUNT20_BOUNDARY 1 "$(count "$(log vuln-count20)" 'wire_items=20 maxvars=20 ptr_slot_bytes=8')"

# --- chosen bytes from wire, guarded output past MaxVars ------------------
run bytes ./bin/vuln-gpp bytes
check BYTES_RC 0 "$(rc_of bytes)"
check BYTES_PLACEMENT 1 "$(count "$(log bytes)" 'chosen_bytes wire_offsets=16..23 out_offsets=24..31 count=8 bytes=deadbeef5a5aa5a5 canary32=0xab')"
run bytes2 ./bin/vuln-gpp bytes2
check BYTES2_RC 0 "$(rc_of bytes2)"
check BYTES2_PLACEMENT 1 "$(count "$(log bytes2)" 'chosen_bytes wire_offsets=16..19 out_offsets=28..31 count=4 bytes=11223344 canary32=0xab')"

# --- DERIVED clamp control (sibling read-handler guard, NOT vendor fix) ---
run derived-clamp ./bin/fixed-gpp clamp
check DERIVED_CLAMP_RC 0 "$(rc_of derived-clamp)"
check DERIVED_CLAMP_CLEAN 0 "$(count "$(log derived-clamp)" 'ERROR: AddressSanitizer')"
check DERIVED_CLAMP_WIRE 1 "$(count "$(log derived-clamp)" 'wire_items=255 maxvars=20 ptr_slot_bytes=8')"
check DERIVED_CLAMP_EFFECT 1 "$(count "$(log derived-clamp)" 'result=1 answer_size=34 canary32=0xab')"
run derived-clamp-clang ./bin/fixed-clangpp clamp
check DERIVED_CLANG_RC 0 "$(rc_of derived-clamp-clang)"
check DERIVED_CLANG_CLEAN 0 "$(count "$(log derived-clamp-clang)" 'ERROR: AddressSanitizer')"
run fixed-safe ./bin/fixed-gpp safe
check DERIVED_SAFE_RC 0 "$(rc_of fixed-safe)"
check DERIVED_SAFE_CLEAN 0 "$(count "$(log fixed-safe)" 'ERROR: AddressSanitizer')"

printf 'RUN_ALL_OK %s PASS / %s FAIL\n' "$PASS" "$FAIL" | tee runs-summary.txt
[ "$FAIL" -eq 0 ]
