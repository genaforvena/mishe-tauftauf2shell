#!/bin/sh
# Downstream consequence of a dump-controlled AST allocator header write.
# Build: AST 9.5.0 configured with AST_WITH_MEMDEBUG=ON and
# AST_WITH_PTHREADS=ON (non-thread-safe MEM_DEBUG does not compile in the
# pinned release: memory.c:5592 uses AST__GLOBALS, which is undefined
# without THREAD_SAFE). See evidence/memdebug-ts-configure.log and
# evidence/memdebug-ts-make.log.
#
# With MEM_DEBUG the 24-byte Memory header grows to 96 bytes and `next`
# becomes a live doubly-linked list pointer used by DeIssue at free time.
# Dump `Prm2 = -23` gives perm[1] = -24, so invperm[-24] = 1 writes axis
# index 1 into the low word of the live `next` pointer. DeIssue then
# dereferences that pointer at memory.c:5699.
set -u
D=$(cd "$(dirname "$0")" && pwd)
cd "$D" || exit 1
mkdir -p evidence
: > evidence/run-memdebug.log

P=0
F=0
emit() { printf '%s\n' "$1" | tee -a evidence/run-memdebug.log; }
pass() { emit "PASS $1"; P=$((P + 1)); }
fail() { emit "FAIL $1"; F=$((F + 1)); }
has() { grep -q -- "$2" "$1"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }

R=../realpath
[ -f "$R/build-memdebug-ts/libast.a" ] && [ -x "$R/gen-rt-memdebug" ] &&
   pass memdebug-build-present || fail memdebug-build-present
has "$R/build-memdebug-ts/CMakeCache.txt" 'AST_WITH_MEMDEBUG:BOOL=ON' &&
   pass memdebug-configured-on || fail memdebug-configured-on
has evidence/memdebug-ts-make.log 'Built target ast-static' &&
   pass memdebug-library-built || fail memdebug-library-built
has evidence/memdebug-make.log 'AST__GLOBALS.*undeclared' &&
   pass memdebug-nonts-negative || fail memdebug-nonts-negative

[ "$(sha dumps/h-next-md.ast)" = "a182a5233ea392461d0af9df681d2861433e08f5ac8776dcc7a0055865dc97af" ] &&
   pass pin-next-md || fail pin-next-md

# --- live header readback: next low word changes from a valid pointer to 1 --
gdb -q -batch \
   -ex 'set pagination off' \
   -ex 'break frame.c:14397' \
   -ex 'break frame.c:14417' \
   -ex 'run rt ../header/dumps/h-next-md.ast evidence/memdebug-gdb-out.ast' \
   -ex 'printf "BEFORE invperm=%p next=%lx magic=%lx size=%lx\n", invperm, *(unsigned long*)((char*)invperm-96), *(unsigned long*)((char*)invperm-88), *(unsigned long*)((char*)invperm-80)' \
   -ex 'continue' \
   -ex 'printf "AFTER  invperm=%p next=%lx magic=%lx size=%lx\n", invperm, *(unsigned long*)((char*)invperm-96), *(unsigned long*)((char*)invperm-88), *(unsigned long*)((char*)invperm-80)' \
   "$R/gen-rt-memdebug" >evidence/memdebug-gdb-readback.out 2>&1
grep '^BEFORE' evidence/memdebug-gdb-readback.out >evidence/memdebug-before.txt
grep '^AFTER' evidence/memdebug-gdb-readback.out >evidence/memdebug-after.txt
has evidence/memdebug-before.txt ' next=[0-9a-f]*[1-9a-f][0-9a-f]* magic=' &&
   pass memdebug-next-before-valid || fail memdebug-next-before-valid
has evidence/memdebug-after.txt ' next=[0-9a-f]*00000001 magic=' &&
   pass memdebug-next-low-word-one || fail memdebug-next-low-word-one
has evidence/memdebug-after.txt ' size=c$' &&
   pass memdebug-size-preserved || fail memdebug-size-preserved

# --- downstream: the corrupted live pointer is dereferenced at free --------
"$R/gen-rt-memdebug" rt dumps/h-next-md.ast evidence/memdebug-next-md-out.ast \
   >evidence/memdebug-next-md.out 2>&1
rc=$?
[ "$rc" -eq 139 ] && pass memdebug-attack-segfault || fail memdebug-attack-segfault
has evidence/memdebug-next-md.out 'Axis index' &&
   pass memdebug-attack-reaches-dump-loop || fail memdebug-attack-reaches-dump-loop

gdb -q -batch \
   -ex 'set pagination off' \
   -ex 'run rt ../header/dumps/h-next-md.ast evidence/memdebug-bt-out.ast' \
   -ex 'bt 4' \
   "$R/gen-rt-memdebug" >evidence/memdebug-backtrace.out 2>&1
has evidence/memdebug-backtrace.out 'Program received signal SIGSEGV' &&
   pass memdebug-crash-sigsegv || fail memdebug-crash-sigsegv
has evidence/memdebug-backtrace.out 'DeIssue.*memory.c:5699' &&
   pass memdebug-crash-at-next-deref || fail memdebug-crash-at-next-deref
has evidence/memdebug-backtrace.out 'astFree_.*memory.c:2586' &&
   pass memdebug-crash-in-astfree || fail memdebug-crash-in-astfree
has evidence/memdebug-backtrace.out 'Dump.*frame.c:14788' &&
   pass memdebug-crash-from-dump-free || fail memdebug-crash-from-dump-free

"$R/gen-rt-memdebug" rt dumps/h-control.ast evidence/memdebug-control-out.ast \
   >evidence/memdebug-control.out 2>&1
[ $? -eq 0 ] && has evidence/memdebug-control.out 'WRITE result=1' &&
   pass memdebug-control-clean || fail memdebug-control-clean

"$R/gen-rt-fixed" rt dumps/h-next-md.ast evidence/memdebug-fixed-out.ast \
   >evidence/memdebug-fixed.out 2>&1
has evidence/memdebug-fixed.out 'Invalid axis permutation array' &&
   pass fixed-rejects-next-md || fail fixed-rejects-next-md

{
   printf 'MEMDEBUG_BEFORE=%s\n' "$(cat evidence/memdebug-before.txt)"
   printf 'MEMDEBUG_AFTER=%s\n' "$(cat evidence/memdebug-after.txt)"
   printf 'MEMDEBUG_CRASH=%s\n' "$(grep -m1 'Program received' evidence/memdebug-backtrace.out)"
   printf 'MEMDEBUG_FRAME=%s\n' "$(grep -m1 'frame.c:14788' evidence/memdebug-backtrace.out)"
   printf 'MEMDEBUG_DEREF=%s\n' "$(grep -m1 'memory.c:5699' evidence/memdebug-backtrace.out)"
} >evidence/memdebug-observations.txt
[ -s evidence/memdebug-observations.txt ] && pass recorded-memdebug-observations ||
   fail recorded-memdebug-observations

emit "RUN_MEMDEBUG_OK $P PASS / $F FAIL"
[ "$F" -eq 0 ]
