#!/usr/bin/env bash
# Live loopback wire replay for CVE-2026-43994 against pinned vulnerable and
# fixed full coturn builds. All traffic stays on 127.0.0.1.
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
W="$ROOT/coturn-wire"

wait_ready() {
    local port=$1 i
    for i in $(seq 1 20); do
        if python3 - "$port" <<'PY'
import socket, struct, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
s.settimeout(0.4)
pkt = struct.pack(">HHI", 1, 0, 0x2112A442) + bytes(12)
s.sendto(pkt, ("127.0.0.1", int(sys.argv[1])))
try:
    data, _ = s.recvfrom(4096)
    sys.exit(0 if len(data) >= 20 else 1)
except Exception:
    sys.exit(1)
PY
        then return 0; fi
        sleep 0.5
    done
    return 1
}

run_case() {
    local variant=$1 mode=$2 port=$3
    local db="$W/turn-$variant.db"
    local slog="$W/wire-$variant-$mode-server.log"
    local plog="$W/wire-$variant-$mode-poc.log"
    python3 "$W/setup-db.py" "$db" >/dev/null
    ASAN_OPTIONS=detect_leaks=0 "$ROOT/coturn-build-$variant/bin/turnserver" \
        --oauth=true -a --realm=lab.example --db="$db" -p "$port" \
        --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 --no-tls --no-dtls \
        > "$slog" 2>&1 &
    local pid=$!
    if ! wait_ready "$port"; then echo "CASE $variant $mode SERVER_NOT_READY"; fi
    python3 "$W/wire-poc.py" 127.0.0.1 "$port" "$mode" > "$plog" 2>&1
    local poc_rc=$?
    sleep 1
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
    local asan=no guard=no
    if grep -q 'AddressSanitizer: stack-buffer-overflow' "$slog"; then asan=yes; fi
    if grep -q 'nonce length too large' "$slog"; then guard=yes; fi
    printf 'CASE %-6s %-9s port=%s poc_rc=%s asan_overflow=%s fixed_guard=%s\n' \
        "$variant" "$mode" "$port" "$poc_rc" "$asan" "$guard"
}

run_case vuln  overflow 3478
run_case vuln  safe16   3479
run_case vuln  safe256  3480
run_case fixed overflow 3481
run_case fixed safe16   3482
run_case fixed safe256  3483
