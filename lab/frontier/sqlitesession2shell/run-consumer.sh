#!/bin/sh
# Loopback replica consumer differential for CVE-2026-119379.
#
# A forked peer sends the pinned changeset over TCP 127.0.0.1 to a consumer
# that applies it through sqlite3changeset_apply().  The consumer uses a
# supported custom SQLite allocator with identity xRoundup and interposes the
# 4-byte aUpdateMask allocation immediately before a live SyncRecord, so a
# readback can observe the chosen offset.  PASS counts are assertions; they
# are not a rung 4 or rung 5 claim.  The tight-allocator condition is required
# and the default glibc allocator's padding contains this write.
set -u
cd "$(dirname "$0")"
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf 'PASS %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$1"; }
chk() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
mkdir -p runs

for pin in vuln fixed; do
  for case in trigger control; do
    ./consumer-$pin-plain "$pin" "pins/changeset-$case.bin" \
      > "runs/consumer-$pin-$case.out" 2>&1; rc=$?
    printf 'CASE consumer %s %s rc=%d\n' "$pin" "$case" "$rc"
    out="runs/consumer-$pin-$case.out"
    chk "consumer $pin $case exits 0" "[ \"$rc\" -eq 0 ]"
    chk "consumer $pin $case prints pinned version" "grep -Fq 'version=' $out"
    chk "consumer $pin $case loopback peer sent all bytes" \
      "grep -Fq 'peer-status=0' $out"
    chk "consumer $pin $case interposes aUpdateMask" \
      "grep -Fq 'INTERPOSE n4-index=7' $out"
    if [ "$case" = trigger ]; then want=242; else want=28; fi
    chk "consumer $pin $case read $want wire bytes" \
      "grep -Fq 'wire-bytes=$want' $out"
    chk "consumer $pin $case prints readback" "grep -Fq 'readback magic=' $out"
    if [ "$pin" = vuln ] && [ "$case" = trigger ]; then
      chk 'vulnerable consumer trigger faults downstream' \
        "grep -Fq 'SIGNAL=11' $out"
      chk 'vulnerable consumer trigger zeroes victim first 4 bytes only' \
        "grep -Fq 'victim-bytes[0..27]=000000004433221188776655ccbbaa99' $out"
      chk 'vulnerable consumer trigger chosen-offset readback' \
        "grep -Fq 'readback magic=00000000 generation=11223344 checksum=55667788 marker=99aabbcc' $out"
      chk 'vulnerable consumer trigger does not reach apply-rc=0' \
        "! grep -Fq 'apply-rc=0' $out"
    else
      chk "$pin consumer $case apply-rc=0" "grep -Fq 'apply-rc=0' $out"
      chk "$pin consumer $case no signal" "! grep -Fq 'SIGNAL=' $out"
      chk "$pin consumer $case victim intact" \
        "grep -Fq 'readback magic=53594e43 generation=11223344 checksum=55667788 marker=99aabbcc' $out"
    fi
  done
done

chk 'consumer differential: only vulnerable trigger corrupts the adjacent object' \
  'grep -Fq "readback magic=00000000" runs/consumer-vuln-trigger.out && ! grep -Fq "readback magic=00000000" runs/consumer-vuln-control.out && ! grep -Fq "readback magic=00000000" runs/consumer-fixed-trigger.out && ! grep -Fq "readback magic=00000000" runs/consumer-fixed-control.out'

printf 'CONSUMER PASS=%d FAIL=%d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
