#!/bin/sh
# Local-only replay of the -G token set against the hardened/optimized builds.
# Records raw rc, signal and stdout/stderr per arm; no pass/fail interpretation
# beyond "clean" (ordinary missing-input error) vs "abort/fault".
set -u
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"
mkdir -p evidence-hardened runs-hard
: >evidence-hardened/classification.txt
{
    gcc --version
    printf 'TOOLCHAIN_VULN_ELF\n'
    file runs-hard/samtools-vuln-hard
    readelf -h runs-hard/samtools-vuln-hard | grep Type
    readelf -d runs-hard/samtools-vuln-hard | grep -E 'BIND_NOW|FLAGS_1'
    printf 'FORTIFY_SYMBOLS\n'
    nm -D runs-hard/samtools-vuln-hard | grep -E '__isoc99_fscanf|__stack_chk_fail'
} >evidence-hardened/hardening.txt

python3 - <<'PY'
from pathlib import Path
for n in (1023, 1024, 1200, 2048, 4096):
    Path(f'inputs/rg-{n}.bin').write_bytes(b'A' * 1023 + b'B' * (n - 1023) + b'\n')
PY

run_hard() {
    variant=$1
    n=$2
    LD_LIBRARY_PATH="$ROOT/work-hard/htslib-hard/lib" \
        "./runs-hard/samtools-$variant-hard" mpileup -G "inputs/rg-$n.bin" \
        >"evidence-hardened/hard-$variant-$n.out" 2>&1
    RC=$?
    printf '%s %s rc=%s\n' "$variant" "$n" "$RC" >>evidence-hardened/rc.txt
}

: >evidence-hardened/rc.txt
for variant in vuln fixed; do
    for n in 1023 1024 1200 2048 4096; do
        run_hard "$variant" "$n"
    done
done

for variant in vuln fixed; do
    for n in 1023 1024 1200 2048 4096; do
        f="evidence-hardened/hard-$variant-$n.out"
        tag='clean'
        grep -q 'no input file/data given' "$f" || tag='not-clean'
        grep -qi 'stack smashing detected' "$f" && tag='canary-abort'
        grep -qi '*** %n in writable segment\|*** %s\|fortify' "$f" && tag='fortify'
        grep -q 'Segmentation fault' "$f" && tag='segv'
        printf '%s %s %s\n' "$variant" "$n" "$tag" >>evidence-hardened/classification.txt
    done
done

# A local pinned htslib test BAM makes bam_mpileup() return normally instead of
# exiting early, so the canary and saved return address are actually consumed.
BAM=work/htslib/test/mpileup/small.bam
if [ -f "$BAM" ]; then
    : >evidence-hardened/bam-rc.txt
    for variant in vuln fixed; do
        for n in 1023 1024 1200 2048 4096; do
            LD_LIBRARY_PATH="$ROOT/work-hard/htslib-hard/lib" \
                "./runs-hard/samtools-$variant-hard" mpileup -G "inputs/rg-$n.bin" "$BAM" \
                >"evidence-hardened/bam-$variant-$n.out" 2>&1
            RC=$?
            printf '%s %s rc=%s\n' "$variant" "$n" "$RC" >>evidence-hardened/bam-rc.txt
        done
    done
fi

if command -v gdb >/dev/null 2>&1; then
    for n in 1200 2048; do
        gdb -q -batch -x "harness/gdb-hardened-$n.gdb" \
            --args runs-hard/samtools-vuln-hard \
            >"evidence-hardened/gdb-hard-$n.out" 2>&1
    done
    if [ -f "$BAM" ]; then
        gdb -q -batch -x harness/gdb-hardened-bam.gdb \
            --args runs-hard/samtools-vuln-hard \
            >evidence-hardened/gdb-hard-bam.out 2>&1
    fi
else
    printf 'GDB_UNAVAILABLE\n' >evidence-hardened/gdb-unavailable.txt
fi

sha256sum runs-hard/samtools-vuln-hard runs-hard/samtools-fixed-hard \
    >runs-hard/BINARY_SHA256-replay.txt
printf 'RUN_HARDENED_DONE\n'
cat evidence-hardened/rc.txt evidence-hardened/classification.txt
