#!/bin/bash
# Deterministic replay: verbatim pinned __glXDisp_RenderLarge(), upstream-format
# wire bytes. All checks are content-based (ASan PIDs are not stable).
set -u
cd "$(dirname "$0")" || exit 2
E=../evidence
mkdir -p "$E"
python3 extract.py > "$E/extract.log" || exit 2
python3 make_wire.py > "$E/make-wire.log" || exit 2
for mode in vuln fixed; do
  gcc -O0 -g -fsanitize=address -fno-omit-frame-pointer \
      -DFN_INC="\"fn-$mode.inc\"" harness.c -o "asan-$mode" || exit 2
  gcc -O0 -g -DLAYOUT -DFN_INC="\"fn-$mode.inc\"" \
      -Wl,--wrap=realloc -Wl,--wrap=free harness.c -o "layout-$mode" || exit 2
done
P=0; F=0
check() { # name, file, expected fixed strings (one per remaining arg)
  local name="$1" file="$2"; shift 2
  local ok=1 s
  for s in "$@"; do
    if ! grep -Fq -- "$s" "$file"; then
      echo "FAIL $name: missing [$s]"; ok=0
    fi
  done
  if [ "$ok" -eq 1 ]; then echo "PASS $name"; P=$((P+1)); else F=$((F+1)); fi
}
for spec in \
  'asan|vuln|attack|vuln-asan-attack' \
  'asan|fixed|attack|fixed-asan-attack' \
  'asan|vuln|safe|vuln-asan-safe' \
  'asan|fixed|safe|fixed-asan-safe' \
  'asan|vuln|badopcode|vuln-asan-badopcode' \
  'asan|fixed|badopcode|fixed-asan-badopcode' \
  'layout|vuln|attack|vuln-layout-attack' \
  'layout|fixed|attack|fixed-layout-attack' \
  'layout|vuln|safe|vuln-layout-safe' \
  'layout|fixed|safe|fixed-layout-safe'; do
  IFS='|' read -r build pin wire name <<< "$spec"
  "./$build-$pin" "$E/wire-$wire.bin" > "$E/$name.out" 2>&1
  echo "rc=$?" > "$E/$name.rc"
done
check 'R3 ASan WRITE-4096 past 12-byte pinned buffer (21.1.24)' \
  "$E/vuln-asan-attack.out" \
  'ERROR: AddressSanitizer: heap-buffer-overflow' 'WRITE of size 4096' \
  '0 bytes after 12-byte region' 'fn-vuln.inc:112'
check 'R4 chosen 0x44 bytes at offsets 12..4095 in pinned allocation' \
  "$E/vuln-layout-attack.out" \
  'CHOSEN_BYTES_AT_PLANTED_OFFSET=YES COUNT=4084 FIRST_OFFSET=12 ALLOC=12'
check 'Fixed 21.1.25 rejects dataBytes>cmdlen before allocation (ASan)' \
  "$E/fixed-asan-attack.out" 'RETURN=1 largeCmdBufSize=0'
check 'Fixed 21.1.25 rejects dataBytes>cmdlen before allocation (layout)' \
  "$E/fixed-layout-attack.out" 'RETURN=1 largeCmdBufSize=0' \
  'CHOSEN_BYTES_AT_PLANTED_OFFSET=NO'
check 'Vulnerable pin safe dataBytes=12 is clean (ASan)' \
  "$E/vuln-asan-safe.out" 'RETURN=0 largeCmdBufSize=12 largeCmdBytesSoFar=12'
check 'Vulnerable pin safe dataBytes=12 stores no chosen byte past buffer' \
  "$E/vuln-layout-safe.out" 'CHOSEN_BYTES_AT_PLANTED_OFFSET=NO COUNT=0'
check 'Fixed pin safe dataBytes=12 is clean (ASan)' \
  "$E/fixed-asan-safe.out" 'RETURN=0 largeCmdBufSize=12 largeCmdBytesSoFar=12'
check 'Fixed pin safe dataBytes=12 stores no chosen byte past buffer' \
  "$E/fixed-layout-safe.out" 'CHOSEN_BYTES_AT_PLANTED_OFFSET=NO COUNT=0'
check 'Unknown GL opcode rejected by vulnerable pin before allocation' \
  "$E/vuln-asan-badopcode.out" 'RETURN=103 largeCmdBufSize=0'
check 'Unknown GL opcode rejected by fixed pin before allocation' \
  "$E/fixed-asan-badopcode.out" 'RETURN=103 largeCmdBufSize=0'
echo "RUN_ALL_OK $P PASS / $F FAIL"
[ "$F" -eq 0 ]
