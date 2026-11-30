#!/bin/sh
# Sibling unbounded copies in parse_data_blocks(): section name and BANKS list.
# Real assembler output is the primary lane; hand-built extensions test the
# linker copies themselves. All runs are local; no debugger writes target state.
set -eu
cd "$(dirname "$0")"
mkdir -p evidence/sibling
V=../build-vuln-asan/binaries
F=../build-fixed-asan/binaries
P=../build-vuln-plain/binaries
A="ASAN_OPTIONS=detect_leaks=0"
LOG=evidence/sibling.log
: > "$LOG"

python3 generate-inputs.py > /dev/null
python3 sibling-inputs.py > /dev/null

# 1. Assembler caps: what the pinned assembler will emit.
for n in 2044 2047 2048 2100; do
  set +e
  env $A "$V/wla-6502" -o name-$n.o name-$n.s > evidence/sibling/name-$n.asm 2>&1
  rc=$?
  set -e
  printf 'ASM_NAME_%s_RC=%s\n' "$n" "$rc" >> "$LOG"
done
for n in 1000 1023 1024 1100; do
  set +e
  env $A "$V/wla-6502" -o banks-$n.o banks-$n.s > evidence/sibling/banks-$n.asm 2>&1
  rc=$?
  set -e
  printf 'ASM_BANKS_%s_RC=%s\n' "$n" "$rc" >> "$LOG"
done
for n in 2044 2047 1000 1023; do
  env $A "$F/wla-6502" -o name-$n-fixed.o name-$n.s > /dev/null 2>&1 || true
  env $A "$F/wla-6502" -o banks-$n-fixed.o banks-$n.s > /dev/null 2>&1 || true
  printf '[objects]\nname-%s-fixed.o\n' "$n" > linkfile-name-$n-fixed
  printf '[objects]\nbanks-%s-fixed.o\n' "$n" > linkfile-banks-$n-fixed
done

# 2. Link real-assembler objects: vulnerable and fixed ASan both clean.
for f in name-2044 name-2047 banks-1000 banks-1023; do
  set +e
  env $A "$V/wlalink" -b linkfile-$f out-$f.bin > evidence/sibling/$f.vuln.raw 2>&1; rv=$?
  env $A "$F/wlalink" -b linkfile-$f-fixed out-$f-fixed.bin > evidence/sibling/$f.fixed.raw 2>&1; rf=$?
  set -e
  printf 'REAL_%s_VULN_RC=%s\nREAL_%s_VULN_ASAN=%s\nREAL_%s_FIXED_RC=%s\nREAL_%s_FIXED_ASAN=%s\nREAL_%s_OUT_BYTES=%s\n' \
    "$f" "$rv" "$f" "$(grep -c AddressSanitizer evidence/sibling/$f.vuln.raw || true)" \
    "$f" "$rf" "$f" "$(grep -c AddressSanitizer evidence/sibling/$f.fixed.raw || true)" \
    "$f" "$(wc -c < out-$f.bin)" >> "$LOG"
done

# 3. Hand-built fields beyond the assembler cap; fixed binary rejects them.
python3 hand-build-objects.py > /dev/null
for f in hand-name-2107-fixed hand-banks-1103-fixed; do
  set +e
  env $A "$F/wlalink" -b linkfile-$f out-$f.bin > evidence/sibling/$f.fixed.raw 2>&1; rf=$?
  set -e
  msg=$(grep -o 'PARSE_DATA_BLOCKS: Section [a-z ]*too long\.' evidence/sibling/$f.fixed.raw || true)
  printf 'HAND_%s_FIXED_RC=%s\nHAND_%s_FIXED_MSG=%s\nHAND_%s_FIXED_ASAN=%s\n' \
    "$f" "$rf" "$f" "$msg" "$f" "$(grep -c AddressSanitizer evidence/sibling/$f.fixed.raw || true)" >> "$LOG"
done

# 4. Read-only GDB field lengths after the copy; no writes to target state.
gdb_len() {
  label=$1; line=$2; linkfile=$3; var=$4
  gdb -q -batch -ex 'set pagination off' -ex 'set disable-randomization on' \
    -ex "break analyze.c:$line" -ex "run -b $linkfile out-gdb-$label.bin" \
    -ex "printf \"${var}=%d\\n\", (int)strlen(s->$5)" -ex 'continue' \
    --args "$P/wlalink" > evidence/sibling/$label.gdb 2>&1 || true
  printf '%s=%s\n' "$var" "$(grep -o "${var}=[0-9]*" evidence/sibling/$label.gdb | cut -d= -f2 || true)" >> "$LOG"
}
gdb_len real-name 2149 linkfile-name-2047 GDB_REAL_NAME_LEN name
gdb_len real-banks 2184 linkfile-banks-1023 GDB_REAL_BANKS_LEN banks
gdb_len hand-name 2149 linkfile-hand-name-2107 GDB_HAND_NAME_LEN name
gdb_len hand-banks 2184 linkfile-hand-banks-1103 GDB_HAND_BANKS_LEN banks
gdb_len hand-name-banks 2149 linkfile-hand-name-2107 HAND_NAME_BANKS_LEN banks

PASS=0; FAIL=0
check() { if grep -qx "$2" "$LOG"; then PASS=$((PASS+1)); else echo "FAIL $1 (want $2)"; FAIL=$((FAIL+1)); fi; }
check 'name 2044 assembles' 'ASM_NAME_2044_RC=0'
check 'name 2047 assembles' 'ASM_NAME_2047_RC=0'
check 'name 2048 assembler aborts' 'ASM_NAME_2048_RC=134'
check 'name 2100 assembler aborts' 'ASM_NAME_2100_RC=134'
check 'banks 1000 assembles' 'ASM_BANKS_1000_RC=0'
check 'banks 1023 assembles' 'ASM_BANKS_1023_RC=0'
check 'banks 1024 token rejected' 'ASM_BANKS_1024_RC=1'
check 'banks 1100 token rejected' 'ASM_BANKS_1100_RC=1'
for f in name-2044 name-2047 banks-1000 banks-1023; do
  check "$f vuln rc" "REAL_${f}_VULN_RC=0"
  check "$f vuln asan clean" "REAL_${f}_VULN_ASAN=0"
  check "$f fixed rc" "REAL_${f}_FIXED_RC=0"
  check "$f fixed asan clean" "REAL_${f}_FIXED_ASAN=0"
  check "$f 1-byte output" "REAL_${f}_OUT_BYTES=1"
done
check 'hand name fixed reject' 'HAND_hand-name-2107-fixed_FIXED_RC=1'
check 'hand name fixed message' 'HAND_hand-name-2107-fixed_FIXED_MSG=PARSE_DATA_BLOCKS: Section name is too long.'
check 'hand banks fixed reject' 'HAND_hand-banks-1103-fixed_FIXED_RC=1'
check 'hand banks fixed message' 'HAND_hand-banks-1103-fixed_FIXED_MSG=PARSE_DATA_BLOCKS: Section bank list is too long.'
check 'real name length fits' 'GDB_REAL_NAME_LEN=2047'
check 'real banks length fits' 'GDB_REAL_BANKS_LEN=2045'
check 'hand name field overflow' 'GDB_HAND_NAME_LEN=2107'
check 'hand banks field overflow' 'GDB_HAND_BANKS_LEN=2205'
check 'hand name spills into banks field' 'HAND_NAME_BANKS_LEN=59'
echo "SIBLING_OK $PASS PASS / $FAIL FAIL"
[ "$FAIL" -eq 0 ]
