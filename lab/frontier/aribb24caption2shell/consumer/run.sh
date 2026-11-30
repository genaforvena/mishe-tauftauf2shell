#!/bin/sh
# Loopback-only consumer replay for CVE-2026-112280.
# Tiny caller of the public arib_parse_pes() reading a locally generated
# caption PES from a file. No network, no media player, no external system.
set -u
D=$(dirname "$0")
cd "$D" || exit 1
mkdir -p evidence
P=0
F=0
pass() { printf 'PASS %s\n' "$1"; P=$((P + 1)); }
fail() { printf 'FAIL %s\n' "$1"; F=$((F + 1)); }
has() { grep -q -- "$2" "$1"; }
nothas() { ! grep -q -- "$2" "$1"; }

V=../src/pinned
INC="-I $V"
SRC="$V/drcs.c $V/decoder.c $V/md5.c $V/aribb24.c"
WRAP='-Wl,--wrap=calloc'
ASAN='ASAN_OPTIONS=detect_leaks=0'
CFLAGS='-g -O0 -fno-omit-frame-pointer'

# --- builds ---------------------------------------------------------------
gcc $CFLAGS -o genpes genpes.c 2>evidence/build-genpes.log && pass build-genpes || fail build-genpes
gcc $CFLAGS $INC -fsanitize=address -o consumer-asan consumer.c $SRC -lm 2>evidence/build-asan.log && pass build-asan || fail build-asan
gcc -g3 -O0 $INC -DWRAP_VICTIM $WRAP -o consumer-plain consumer.c $SRC -lm 2>evidence/build-plain.log && pass build-plain || fail build-plain
gcc -g3 -O0 $INC -DWRAP_RECORD $WRAP -o consumer-natural consumer.c $SRC -lm 2>evidence/build-natural.log && pass build-natural || fail build-natural
gcc -g3 -O0 $INC -DFIXED -DWRAP_VICTIM $WRAP -o consumer-fixed consumer.c $SRC -lm 2>evidence/build-fixed.log && pass build-fixed || fail build-fixed

# --- locally generated inputs ---------------------------------------------
./genpes attack.bin 16 64 0x41 >evidence/gen-attack.log 2>&1
./genpes attack-ptr.bin 16 64 0x41 32 1122334455667788 >evidence/gen-attack-ptr.log 2>&1
./genpes safe.bin 16 8 0x41 >evidence/gen-safe.log 2>&1
[ -s attack.bin ] && [ -s attack-ptr.bin ] && [ -s safe.bin ] && pass gen-local-pes || fail gen-local-pes

# --- ASan: real store through the public API, file-fed input --------------
env $ASAN ./consumer-asan attack.bin 16 >evidence/asan-attack.out 2>&1
[ $? -ne 0 ] && has evidence/asan-attack.out 'heap-buffer-overflow' && \
    has evidence/asan-attack.out 'WRITE of size 64' && \
    has evidence/asan-attack.out 'parser.c:71' && \
    has evidence/asan-attack.out '17-byte region' && \
    has evidence/asan-attack.out 'arib_parse_pes' && pass asan-file-attack || fail asan-file-attack
env $ASAN ./consumer-asan safe.bin 16 >evidence/asan-safe.out 2>&1
[ $? -eq 0 ] && nothas evidence/asan-safe.out 'AddressSanitizer' && pass asan-file-safe || fail asan-file-safe

# --- Real glibc layout with labeled grooming: header + pointer sweep ------
./consumer-plain attack-ptr.bin 16 >evidence/plain-attack.out 2>&1
[ $? -eq 0 ] && has evidence/plain-attack.out 'SUBSIZE=64' && \
    has evidence/plain-attack.out 'caption_req=17' && \
    has evidence/plain-attack.out 'ALLOCS n=5 reqs=16,7016,32,17,65,' && \
    pass plain-attack-parsed || fail plain-attack-parsed
has evidence/plain-attack.out 'HDR before=0x51 after=0x' && \
    has evidence/plain-attack.out 'HDR .* changed=YES' && pass plain-header-corrupt || fail plain-header-corrupt
has evidence/plain-attack.out 'PTR .* changed=YES' && \
    has evidence/plain-attack.out 'PTR_BYTES after=1122334455667788' && \
    pass plain-pointer-control || fail plain-pointer-control
has evidence/plain-attack.out 'BYTE off=17 val=' && \
    has evidence/plain-attack.out 'BYTE off=63 val=' && pass plain-span-47 || fail plain-span-47

# --- Safe-input control: same layout, in-bounds unit ----------------------
./consumer-plain safe.bin 16 >evidence/plain-safe.out 2>&1
[ $? -eq 0 ] && has evidence/plain-safe.out 'SUBSIZE=8' && \
    has evidence/plain-safe.out 'HDR .* changed=NO' && \
    has evidence/plain-safe.out 'PTR .* changed=NO' && pass plain-safe-control || fail plain-safe-control

# --- Natural layout: no grooming, parser's own adjacent source buffer -----
./consumer-natural attack.bin 16 >evidence/natural-attack.out 2>&1
NAT_RC=$?
printf 'NATURAL_RC=%d\n' "$NAT_RC" >>evidence/natural-attack.out
has evidence/natural-attack.out 'CAPTION_HIT req=17 idx=3' && \
    has evidence/natural-attack.out 'CONSUMER_INPUT' && pass natural-alloc-seq || fail natural-alloc-seq
if [ "$NAT_RC" -ne 0 ]; then
    has evidence/natural-attack.out 'double free or corruption (out)' && \
        pass natural-free-abort || fail natural-free-abort
else
    has evidence/natural-attack.out 'NATURAL_HDR at24=0x' && \
        has evidence/natural-attack.out 'BYTE off=24 val=' && pass natural-header-dump || fail natural-header-dump
fi

# --- Natural layout, safe input: no abort ---------------------------------
./consumer-natural safe.bin 16 >evidence/natural-safe.out 2>&1
[ $? -eq 0 ] && has evidence/natural-safe.out 'SUBSIZE=8' && \
    has evidence/natural-safe.out 'CAPTION_HIT req=17 idx=3' && \
    pass natural-safe-control || fail natural-safe-control

# --- GDB: abort is the parser's own free() on the corrupted size ----------
if command -v gdb >/dev/null 2>&1; then
    gdb -q -batch -ex run -ex 'bt 20' --args ./consumer-natural attack.bin 16 \
        >evidence/gdb-natural-abort.out 2>&1
    has evidence/gdb-natural-abort.out 'double free or corruption (out)' && \
        has evidence/gdb-natural-abort.out '_int_free_merge_chunk' && \
        has evidence/gdb-natural-abort.out 'parse_data_unit_statement_body' && \
        has evidence/gdb-natural-abort.out 'parser.c:75' && \
        has evidence/gdb-natural-abort.out 'arib_parse_pes' && \
        pass gdb-natural-causality || fail gdb-natural-causality
else
    fail gdb-natural-causality
fi
# --- Local guard control: same crafted file, fixed parser -----------------
./consumer-fixed attack-ptr.bin 16 >evidence/fixed-attack.out 2>&1
[ $? -eq 0 ] && has evidence/fixed-attack.out 'SUBSIZE=0' && \
    has evidence/fixed-attack.out 'PTR .* changed=NO' && \
    nothas evidence/fixed-attack.out 'AddressSanitizer' && pass fixed-guard-control || fail fixed-guard-control

printf 'CONSUMER_RUN_ALL_OK %d PASS / %d FAIL\n' "$P" "$F"
[ "$F" -eq 0 ]
