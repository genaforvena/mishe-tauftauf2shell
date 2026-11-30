#!/bin/sh
# W383 bounded experiment: does the wire-controlled redirect execute a
# lab-chosen benign command in a live loopback-fed client? Three arms:
# vulnerable v1.22.0, fixed v1.22.1 and byte_count=4 safe input.
# Stable tokens only: no unique paths, ports, PIDs or binary addresses enter
# the summary hash. The original run-all.sh and its 11 pins are untouched.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build evidence
CC=${CC:-gcc}
COMMON="-g -O0 -w -I src"
PLAIN="-fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -no-pie"

$CC $COMMON $PLAIN src/nanomodbus-v1.22.0.c harness/client-cmd.c -o build/cmd-vuln
$CC $COMMON $PLAIN src/nanomodbus-v1.22.1.c harness/client-cmd.c -o build/cmd-fixed

address() {
    nm -n "$1" | awk '/ benign_cmd$/{print $1}'
}
memhex() {
    python3 -c 'import struct,sys;a=int(sys.argv[1],16);print("4343434343434343"+"0100000000000000"+struct.pack("<Q",a).hex())' "$1"
}

CHECKS=""
FAIL=0
check() {
    if grep -q "$2" "$1"; then
        CHECKS="$CHECKS
CHECK_OK $3"
    else
        CHECKS="$CHECKS
CHECK_FAIL $3"
        FAIL=$((FAIL + 1))
    fi
}
absent() {
    if grep -q "$2" "$1"; then
        CHECKS="$CHECKS
CHECK_FAIL $3"
        FAIL=$((FAIL + 1))
    else
        CHECKS="$CHECKS
CHECK_OK $3"
    fi
}

PIN_COUNT=$(sha256sum -c SHA256SUMS 2>/dev/null | awk '$2 == "OK" {n++} END {print n+0}')
echo "PIN_OK $PIN_COUNT"
[ "$PIN_COUNT" -eq 11 ] || FAIL=$((FAIL + 1))
CMD_PIN_COUNT=$(sha256sum -c SHA256SUMS.cmd 2>/dev/null | awk '$2 == "OK" {n++} END {print n+0}')
echo "CMD_PIN_OK $CMD_PIN_COUNT"
[ "$CMD_PIN_COUNT" -eq 3 ] || FAIL=$((FAIL + 1))

VULN_MEM=$(memhex "$(address build/cmd-vuln)")
NMBS_MEM_HEX="$VULN_MEM" NMBS_BYTE=0x43 \
    python3 harness/cmd-replay.py build/cmd-vuln cmd-vuln-attack >/dev/null
check evidence/cmd-vuln-attack.cmd.out 'CMD_FILE_CREATED True' 'vuln-command-side-effect'
check evidence/cmd-vuln-attack.server.out 'SERVER_ATTACK_SENT' 'vuln-wire-attack-sent'
absent evidence/cmd-vuln-attack.client.out 'READ_RC' 'vuln-no-normal-return'

FIXED_MEM=$(memhex "$(address build/cmd-fixed)")
NMBS_MEM_HEX="$FIXED_MEM" NMBS_BYTE=0x43 \
    python3 harness/cmd-replay.py build/cmd-fixed cmd-fixed-attack >/dev/null
check evidence/cmd-fixed-attack.client.out 'READ_RC -2 REG0 0000 REG1 0000' 'fixed-rejects-attack'
check evidence/cmd-fixed-attack.cmd.out 'CMD_FILE_CREATED False' 'fixed-no-command-side-effect'
absent evidence/cmd-fixed-attack.client.out 'AddressSanitizer' 'fixed-no-asan'

NMBS_COUNT=4 python3 harness/cmd-replay.py build/cmd-vuln cmd-vuln-safe >/dev/null
check evidence/cmd-vuln-safe.client.out 'REG0 4141 REG1 4141' 'safe-byte-count'
check evidence/cmd-vuln-safe.cmd.out 'CMD_FILE_CREATED False' 'safe-no-command-side-effect'
absent evidence/cmd-vuln-safe.client.out 'AddressSanitizer' 'safe-no-asan'

printf '%s\n' "$CHECKS" | grep -E '^CHECK_' || true
printf '%s\n' "$CHECKS" | grep -c '^CHECK_OK' | sed 's/^/CMD_RUN_OK /'
echo "CMD_RUN_FAIL $FAIL"
printf '%s\n' "$CHECKS" | grep -E '^CHECK_(OK|FAIL)' | sha256sum | awk '{print "CMD_SUMMARY_SHA256 " $1}'
[ "$FAIL" -eq 0 ]
