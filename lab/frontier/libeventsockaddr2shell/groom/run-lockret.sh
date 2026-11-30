#!/bin/bash
# Supplementary probe: step out of ___pthread_mutex_lock after the groomed
# address is accepted and record its return value (0 == lock succeeded).
# Same binaries, ASLR-off personality, and fixed-address mutex as run-groom.sh.
set -uo pipefail
D="$(cd "$(dirname "$0")/.." && pwd)"
G="$D/groom"
E="$G/evidence"
mkdir -p "$E"
SOCK=/tmp/libevent_r1.sock
ADDR=0x300000000000
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf 'PASS %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf 'FAIL %s\n' "$1"; }
has() { local n="$1" f="$2" p="$3"; if grep -Eq -- "$p" "$f" 2>/dev/null; then ok "$n"; else bad "$n [missing: $p]"; fi; }
hasnt() { local n="$1" f="$2" p="$3"; if grep -Eq -- "$p" "$f" 2>/dev/null; then bad "$n [unexpected: $p]"; else ok "$n"; fi; }

gcc -shared -fPIC -O2 -pthread -o "$G/groom_preload.so" "$G/groom_preload.c" || exit 1
log="$E/lockret.gdb.log"; cmd="$E/lockret.gdb.cmd"; addrfile="$E/lockret.addr"
rm -f "$SOCK" "$log" "$addrfile"
cat > "$cmd" <<GDB
set pagination off
set confirm off
set breakpoint pending on
set disable-randomization on
handle SIGPIPE nostop noprint pass
handle SIGSEGV stop nopass
break ___pthread_mutex_lock if mutex == $ADDR
commands
silent
printf "GROOM_LOCK mutex=%p\n", mutex
bt 4
finish
continue
end
run
GDB
setarch -R gdb -batch -x "$cmd" --args \
    env LD_PRELOAD="$G/groom_preload.so" GROOM_ADDR="$ADDR" \
    GROOM_ADDR_FILE="$addrfile" "$D/build-vuln-prod/r1_server_threaded" \
    >"$log" 2>&1 &
pid=$!
for i in $(seq 1 100); do [ -f "$addrfile" ] && break; sleep 0.05; done
for i in $(seq 1 100); do [ -S "$SOCK" ] && break; sleep 0.05; done
"$D/build-vuln-prod/r1_client" set 102 "$ADDR" >"$E/lockret.client" 2>&1 || true
sleep 0.8
# gdb -batch ends the command file at `finish`, so it reaps the inferior;
# liveness after a resumed lock is covered by run-groom.sh, not here.
kill -9 "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
rm -f "$SOCK"


has 'lockret: chosen mutex reached pthread_mutex_lock' "$log" "GROOM_LOCK mutex=0x300000000000"
has 'lockret: pthread_mutex_lock returned 0' "$log" 'Value returned is \$1 = 0'
hasnt 'lockret: no SIGSEGV' "$log" 'Program received signal SIGSEGV'
printf 'lockret: gdb log SHA-256: %s\n' "$(sha256sum "$log" | cut -d' ' -f1)"
printf 'LOCKRET: %d PASS / %d FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
