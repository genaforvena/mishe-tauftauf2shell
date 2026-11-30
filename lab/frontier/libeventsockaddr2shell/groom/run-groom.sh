#!/bin/bash
# Bounded W323 experiment: disable ASLR, map a valid recursive pthread_mutex_t
# at a known low address in the vulnerable production server, and supply that
# address in the six bytes at sun_path[102..107].  Observe whether the chosen
# mutex is accepted by ___pthread_mutex_lock without a fault.  Controls:
# no groom (same address, no mapping), fixed commit, loopback TCP.
# All sockets are local; no external target is contacted.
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
wait_sock() { for i in $(seq 1 100); do [ -S "$SOCK" ] && return 0; sleep 0.05; done; return 1; }

gcc -shared -fPIC -O2 -pthread -o "$G/groom_preload.so" "$G/groom_preload.c" || exit 1

run_case() { # variant mode label preload(yes|no)
    local variant="$1" mode="$2" label="$3" preload="$4"
    local log="$E/$label.gdb.log" cmd="$E/$label.gdb.cmd" addrfile="$E/$label.addr"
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
continue
end
run
echo === RUN STOPPED ===
info registers rdi rsi rip
bt 8
printf "raw si_addr = %p\n", \$_siginfo._sifields._sigfault.si_addr
quit
GDB
    local -a sargs=("$D/build-$variant-prod/r1_server_threaded")
    [ "$mode" = tcp ] && sargs+=(tcp)
    if [ "$preload" = yes ]; then
        setarch -R gdb -batch -x "$cmd" --args \
            env LD_PRELOAD="$G/groom_preload.so" GROOM_ADDR="$ADDR" \
            GROOM_ADDR_FILE="$addrfile" "${sargs[@]}" >"$log" 2>&1 &
    else
        setarch -R gdb -batch -x "$cmd" --args "${sargs[@]}" >"$log" 2>&1 &
    fi
    local pid=$!
    if [ "$preload" = yes ]; then
        for i in $(seq 1 100); do [ -f "$addrfile" ] && break; sleep 0.05; done
    fi
    if [ "$mode" = tcp ]; then sleep 0.7; else wait_sock || true; fi
    if [ "$mode" = tcp ]; then
        "$D/build-vuln-prod/r1_client" tcp >"$E/$label.client" 2>&1 || true
    else
        "$D/build-vuln-prod/r1_client" set 102 "$ADDR" >"$E/$label.client" 2>&1 || true
    fi
    sleep 0.5
    python3 - "$mode" >"$E/$label.second" 2>&1 <<'PY' || true
import socket, sys
mode = sys.argv[1]
if mode == 'tcp':
    s = socket.create_connection(('127.0.0.1', 18081), timeout=2)
else:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(b'\x00S')  # 4-byte abstract peer sockaddr: kernel reports 4, safe
    s.connect('/tmp/libevent_r1.sock')
s.settimeout(2)
s.sendall(b'GET / HTTP/1.0\r\n\r\n')
print('CONNECTED mode=%s' % ('tcp' if mode == 'tcp' else 'unix'))
s.close()
PY
    sleep 0.5
    if kill -0 "$pid" 2>/dev/null; then echo yes; else echo no; fi > "$E/$label.alive"
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    rm -f "$SOCK"
}

echo '=== pins / binaries ==='
for b in build-vuln-prod/r1_server_threaded build-fixed-prod/r1_server_threaded build-vuln-prod/r1_client; do
    if [ -x "$D/$b" ]; then ok "binary $b"; else bad "binary $b missing"; fi
done
if setarch -R /bin/sh -c 'grep -q ADDR_NO_RANDOMIZE /proc/self/personality' 2>/dev/null; then
    ok 'setarch -R personality active'
else
    # /proc/self/personality is not exposed on every kernel; check the flag value.
    p=$(setarch -R /bin/sh -c 'cat /proc/self/personality' 2>/dev/null || true)
    if [ -n "$p" ]; then ok "setarch -R personality=0x$p"; else bad 'setarch -R personality check unavailable'; fi
fi

echo '=== groomed vulnerable server, ASLR off ==='
run_case vuln attack groom yes
has 'groom: chosen address published' "$E/groom.addr" "0x300000000000"
has 'groom: client wrote address at sun_path[102..107]' "$E/groom.client" 'sun_path\[102\.\.107\] = 0x0000300000000000'
has 'groom: chosen mutex reached ___pthread_mutex_lock' "$E/groom.gdb.log" "GROOM_LOCK mutex=0x300000000000"
hasnt 'groom: no SIGSEGV' "$E/groom.gdb.log" 'Program received signal SIGSEGV'
has 'groom: server alive after attack' "$E/groom.alive" 'yes'
has 'groom: second safe connection accepted' "$E/groom.second" 'CONNECTED mode=unix'

echo '=== control: same address, no groom mapping ==='
run_case vuln attack nogroom no
has 'nogroom: chosen mutex reached ___pthread_mutex_lock' "$E/nogroom.gdb.log" "GROOM_LOCK mutex=0x300000000000"
has 'nogroom: SIGSEGV at mutex+0x10' "$E/nogroom.gdb.log" 'raw si_addr = 0x300000000010'
has 'nogroom: server dead' "$E/nogroom.alive" 'no'

echo '=== control: fixed commit, ASLR off, groom mapping present ==='
run_case fixed attack fixed yes
hasnt 'fixed: chosen mutex never locked' "$E/fixed.gdb.log" 'GROOM_LOCK mutex=0x300000000000'
hasnt 'fixed: no SIGSEGV' "$E/fixed.gdb.log" 'Program received signal SIGSEGV'
has 'fixed: server alive after attack' "$E/fixed.alive" 'yes'
has 'fixed: second safe connection accepted' "$E/fixed.second" 'CONNECTED mode=unix'

echo '=== control: loopback TCP, ASLR off, groom mapping present ==='
run_case vuln tcp tcp yes
hasnt 'tcp: chosen mutex never locked' "$E/tcp.gdb.log" 'GROOM_LOCK mutex=0x300000000000'
hasnt 'tcp: no SIGSEGV' "$E/tcp.gdb.log" 'Program received signal SIGSEGV'
has 'tcp: server alive after attack' "$E/tcp.alive" 'yes'
has 'tcp: second safe connection accepted' "$E/tcp.second" 'CONNECTED mode=tcp'

printf 'GROOM: %d PASS / %d FAIL\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
