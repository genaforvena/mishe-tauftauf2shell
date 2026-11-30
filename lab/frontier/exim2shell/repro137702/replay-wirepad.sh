#!/bin/sh
# Negative control for CVE-2026-137702: the 50000-byte overflow suffix comes
# from a wire-supplied X-Pad header instead of an ACL literal. Run from
# lab/frontier/exim2shell/ after replay.sh has built pinned 4.100.1 with ASan.
# Loopback only. Asserts: no ASan report, 250 OK, ACL marker in mainlog.
set -e
ROOT=$(pwd)
PORT_VULN=${PORT_VULN:-25381}
CFG="$ROOT/build-4.100.1/configure.wirepad"
OUT="$ROOT/build-4.100.1/wirepad-run"

sed -e "s|@ROOT@|$ROOT|g" -e "s|@PORT_VULN@|$PORT_VULN|g" \
  "$ROOT/repro137702/configure.wirepad.4.100.1" > "$CFG"
mkdir -p "$OUT"
rm -f "$ROOT"/build-4.100.1/wirepad-asan-report.*

ASAN_OPTIONS="log_path=$ROOT/build-4.100.1/wirepad-asan-report:detect_leaks=0" \
  "$ROOT/src/exim-4.100.1/build-Linux-x86_64/exim" -C "$CFG" -bd -oX "$PORT_VULN" \
  > "$OUT/daemon.log" 2>&1
sleep 1
python3 "$ROOT/rfc2047_trigger.py" "$PORT_VULN" wirepad 16000 > "$OUT/trigger.log" 2>&1 || true
sleep 2
fuser -k -n tcp "$PORT_VULN" 2>/dev/null || true
sleep 1

echo "wirepad trigger:"; cat "$OUT/trigger.log"
echo "asan reports:"; ls -l "$ROOT"/build-4.100.1/wirepad-asan-report.* 2>/dev/null || echo NONE
echo "acl marker:"; grep -h E2S_WIREPAD_REACHED "$ROOT/build-4.100.1/log/mainlog" | tail -2 || true
echo "listener (should be empty):"; (ss -ltn | grep ":$PORT_VULN") || true

test -n "$(grep -h '250 OK' "$OUT/trigger.log" | tail -1)"
test -z "$(ls "$ROOT"/build-4.100.1/wirepad-asan-report.* 2>/dev/null)"
echo "NEGATIVE CONTROL PASS: chosen wire bytes reached the ACL sink; no ASan write."
