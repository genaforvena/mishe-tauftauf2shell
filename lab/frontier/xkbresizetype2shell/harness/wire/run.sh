#!/bin/sh
# Live loopback replay of the upstream two-phase XkbSetMap recipe.
# Attack: 63 levels -> fortify abort in SrvXkbResizeKeyType.
# Control: 3 levels -> server alive, chosen sym maps read back.
# Usage: DISPLAY_NUM=99 sh wire/run.sh   (Xvfb, python3 required)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
EV=${EVIDENCE_DIR:-"$HERE/../evidence"}
D=${DISPLAY_NUM:-99}
fail=0
note() { printf '%s\n' "$*"; }

start_server() {
    if [ -e "/tmp/.X${D}-lock" ]; then
        note "LOCK_BUSY /tmp/.X${D}-lock"
        exit 2
    fi
    ${XVFB_BIN:-Xvfb} ":${D}" -nolisten tcp -screen 0 1024x768x24 >"$EV/wire-xvfb-$1.out" 2>&1 &
    SRV=$!
    sleep 3
}

stop_server() {
    kill "$SRV" 2>/dev/null || true
    wait "$SRV" 2>/dev/null || true
    SRV=
}

trap 'if [ -n "${SRV:-}" ]; then stop_server; fi' EXIT

start_server attack
python3 "$HERE/replay.py" "$D" 63 >"$EV/wire-attack.out" 2>&1 || true
ATTACK_RC=0
i=0
while kill -0 "$SRV" 2>/dev/null && [ "$i" -lt 20 ]; do
    sleep 0.2
    i=$((i + 1))
done
if ! kill -0 "$SRV" 2>/dev/null; then
    wait "$SRV" 2>/dev/null
    ATTACK_RC=$?
fi
if { grep -q 'buffer overflow detected' "$EV/wire-xvfb-attack.out" ||
     grep -q 'ERROR: AddressSanitizer: heap-buffer-overflow' "$EV/wire-xvfb-attack.out"; } &&
   grep -q 'SrvXkbResizeKeyType' "$EV/wire-xvfb-attack.out" &&
   [ "$ATTACK_RC" -ne 0 ]; then
    note "ATTACK_OK server rc=$ATTACK_RC sink overflow detected in SrvXkbResizeKeyType"
else
    note "ATTACK_FAIL server rc=$ATTACK_RC"
    fail=$((fail + 1))
fi
stop_server

start_server control
python3 "$HERE/replay.py" "$D" 3 >"$EV/wire-control.out" 2>&1 || true
if kill -0 "$SRV" 2>/dev/null &&
   grep -q 'TARGET_LEVELS=3' "$EV/wire-control.out" &&
   grep -q 'REPLAY_DONE' "$EV/wire-control.out"; then
    note "CONTROL_OK 3 levels, server alive, readback confirmed"
else
    note "CONTROL_FAIL"
    fail=$((fail + 1))
fi
stop_server

if [ "$fail" -eq 0 ]; then
    note "WIRE_OK"
else
    note "WIRE_FAIL $fail"
fi
exit "$fail"
