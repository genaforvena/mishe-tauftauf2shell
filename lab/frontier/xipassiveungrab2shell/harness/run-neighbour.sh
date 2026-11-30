#!/bin/sh
# Replayable bounded experiment for operator DM #7792 (2026-11-30):
# does the verbatim 21.1.24 BITCLEAR sink reach glibc adjacent-chunk metadata
# or a safe-linked tcache fd, and does a follow-on malloc take the changed fd?
# Synthetic grooming inside this harness; no live X server and no wire request.
set -u
D=$(dirname "$0")
cd "$D" || exit 1
mkdir -p evidence
P=0
F=0
pass() { printf 'PASS %s\n' "$1"; P=$((P + 1)); }
fail() { printf 'FAIL %s\n' "$1"; F=$((F + 1)); }
has() { grep -q -- "$2" "$1"; }

CFLAGS='-g -O0 -fno-omit-frame-pointer'
gcc $CFLAGS -o neighbour neighbour.c 2>evidence/build-neighbour.log && pass build-neighbour || fail build-neighbour

# Deterministic metadata reach: 32-byte request -> 0x30 chunk, so the next
# chunk's size field is at mask+40. 0x140 clears PREV_INUSE, 0x144 clears 0x10.
./neighbour meta 0 >evidence/neighbour-meta-140.out 2>&1
has evidence/neighbour-meta-140.out 'DELTA=48 B_SIZE=0x31' && \
    has evidence/neighbour-meta-140.out 'B_SIZE_AFTER=0x30 CHANGED=YES' && \
    has evidence/neighbour-meta-140.out 'A_SIZE=0x31' && pass meta-prev-inuse || fail meta-prev-inuse
./neighbour meta 4 >evidence/neighbour-meta-144.out 2>&1
has evidence/neighbour-meta-144.out 'B_SIZE_AFTER=0x21 CHANGED=YES' && pass meta-size-bit || fail meta-size-bit

# tcache fd reach. Which bit is set in the safe-linked fd depends on ASLR, so
# sweep all 32 bits and require at least one measured change; when it happens
# the decoded next pointer must be the one the follow-on malloc returns.
near_changed=0
near_follow=0
for b in $(seq 0 31); do
    ./neighbour near "$b" >"evidence/neighbour-near-$b.out" 2>&1
    if has "evidence/neighbour-near-$b.out" 'NEAR_SINK.*CHANGED=YES'; then
        near_changed=$((near_changed + 1))
        has "evidence/neighbour-near-$b.out" 'DEC_FLIPPED=YES' && \
            has "evidence/neighbour-near-$b.out" 'P2_IS_DECODED_FD=YES' && \
            near_follow=$((near_follow + 1))
    fi
done
[ "$near_changed" -gt 0 ] && pass near-fd-reachable || fail near-fd-reachable
[ "$near_changed" -gt 0 ] && [ "$near_follow" -eq "$near_changed" ] && pass near-fd-follow || fail near-fd-follow

far_overlap=0
for b in $(seq 0 31); do
    ./neighbour far "$b" >"evidence/neighbour-far-$b.out" 2>&1
    if has "evidence/neighbour-far-$b.out" 'FAR_SINK.*CHANGED=YES'; then
        far_changed=$((far_changed + 1))
        has "evidence/neighbour-far-$b.out" 'DEC_FLIPPED=YES' && \
            has "evidence/neighbour-far-$b.out" 'P2_IS_DECODED_FD=YES' && \
            far_follow=$((far_follow + 1))
        has "evidence/neighbour-far-$b.out" 'P2_OVERLAPS_V_HEADER=YES' && \
            far_overlap=$((far_overlap + 1))
    fi
done
[ "$far_changed" -gt 0 ] && pass far-fd-reachable || fail far-fd-reachable
[ "$far_changed" -gt 0 ] && [ "$far_follow" -eq "$far_changed" ] && pass far-fd-follow || fail far-fd-follow
printf 'INFO NEAR_CHANGED=%d NEAR_FOLLOWED=%d FAR_CHANGED=%d FAR_FOLLOWED=%d FAR_OVERLAP=%d\n' \
    "$near_changed" "$near_follow" "$far_changed" "$far_follow" "$far_overlap"

# Fixed 21.1.25 gate must reject every modifier used above.
for m in 0x140 0x144 0x184 0x10006; do
    ./driver-fixed "$m" >"evidence/neighbour-fixed-$m.out" 2>&1
    has "evidence/neighbour-fixed-$m.out" 'GATE=BADVALUE' && \
        has "evidence/neighbour-fixed-$m.out" 'SINK=NO' && \
        pass "fixed-rejects-$m" || fail "fixed-rejects-$m"
done

printf 'NEIGHBOUR_OK %d PASS / %d FAIL\n' "$P" "$F"
[ "$F" -eq 0 ]
