#!/usr/bin/env bash
# Drive the crafted REPORT LUNS reply over a real loopback iSCSI connection.
# Nothing here binds anything but 127.0.0.1; each case uses a distinct port
# and its target exits after one client connection.
set -uo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
OUT="$ROOT/runs/wire-matrix"
mkdir -p "$OUT"
PASS=0
FAIL=0

for variant in vuln fixed; do
    for mode in asan plain; do
        flags='-O0 -g'
        [[ $mode == asan ]] && flags="$flags -fsanitize=address"
        gcc $flags -I "$ROOT/src-$variant-$mode/include" \
            -I "$ROOT/src-$variant-$mode" \
            "$ROOT/harness/wire_client.c" \
            "$ROOT/src-$variant-$mode/lib/.libs/libiscsi.a" \
            -lgnutls -o "$OUT/$variant-$mode" \
            > "$OUT/compile-$variant-$mode.log" 2>&1
        printf 'COMPILE %s-%s rc=%d\n' "$variant" "$mode" "$?"
    done
done

run_case() {
    local name=$1 variant=$2 mode=$3 reply=$4 port=$5
    timeout 15 python3 "$ROOT/harness/loopback_target.py" \
        --port "$port" --reply-hex "$reply" \
        > "$OUT/$name.target.log" 2>&1 &
    local target_pid=$!
    sleep 0.4
    ASAN_OPTIONS=detect_leaks=0 timeout 10 \
        "$OUT/$variant-$mode" "127.0.0.1:$port" \
        > "$OUT/$name.client.log" 2>&1
    printf '%d' "$?" > "$OUT/$name.rc"
    wait "$target_pid" 2>/dev/null
}

REPLY4=00000000
REPLY8=0000000800000000
REPLY16=00000010000000000000000000000000

run_case vuln-asan-4   vuln asan  "$REPLY4"   13300
run_case vuln-plain-4  vuln plain "$REPLY4"   13301
run_case fixed-asan-4  fixed asan "$REPLY4"   13302
run_case fixed-plain-4 fixed plain "$REPLY4"  13303
run_case vuln-asan-8   vuln asan  "$REPLY8"   13304
run_case vuln-plain-16 vuln plain "$REPLY16"  13305

check() {
    local name=$1 expr=$2
    if eval "$expr"; then
        printf 'PASS %s\n' "$name"; PASS=$((PASS+1))
    else
        printf 'FAIL %s\n' "$name"; FAIL=$((FAIL+1))
    fi
}
f() { cat "$OUT/$1.client.log"; }
r() { cat "$OUT/$1.rc"; }
t() { cat "$OUT/$1.target.log"; }

check 'wire-sent-over-loopback'       "t vuln-plain-4 | grep -q 'cdb=a0000000'"
check 'vuln-asan-4-rc'                "[[ \$(r vuln-asan-4) == 1 ]]"
check 'vuln-asan-4-write4'            "f vuln-asan-4 | grep -q 'WRITE of size 4'"
check 'vuln-asan-4-sink-line'         "f vuln-asan-4 | grep -q 'scsi-lowlevel.c:590'"
check 'vuln-plain-4-num-minus1'       "f vuln-plain-4 | grep -q 'num=4294967295 (-1)'"
check 'vuln-plain-4-heap-usable-24'   "f vuln-plain-4 | grep -q 'usable=24'"
check 'fixed-asan-4-nil-clean'        "[[ \$(r fixed-asan-4) == 0 ]] && f fixed-asan-4 | grep -q 'unmarshall=(nil)' && ! f fixed-asan-4 | grep -q AddressSanitizer"
check 'fixed-plain-4-nil'             "[[ \$(r fixed-plain-4) == 0 ]] && f fixed-plain-4 | grep -q 'unmarshall=(nil)'"
check 'vuln-asan-8-safe-clean'        "[[ \$(r vuln-asan-8) == 0 ]] && ! f vuln-asan-8 | grep -q AddressSanitizer"
check 'vuln-plain-16-safe-num1'       "[[ \$(r vuln-plain-16) == 0 ]] && f vuln-plain-16 | grep -q 'num=1 (1)'"
check 'vuln-plain-4-no-adjacent-write' "f vuln-plain-4 | grep -q 'heap bytes after list num: 00 00'"
printf 'TOTAL: %d PASS / %d FAIL\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
