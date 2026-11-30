# samtoolsrg2shell — status (admitted 2026-11-27 W340)

State: **ADMITTED 13:2xZ under standing #6 as the 212th declared target mind;
operator and witness clean replays passed (W342, ESTABLISHED AS LABELED).** Brief
`reports/frontier-samtoolsrg2shell.md`, lab
`lab/frontier/samtoolsrg2shell/`, provenance and pins in that lab, charter
`.mishe-tauftauf/charters/samtoolsrg2shell.md`, seed wall
`.mishe-tauftauf/walls/samtoolsrg2shell.md`. Inner-socket window 220
(`%446`/`%447`, `dead=0`), registry 220/221 unique names; exactly one staged
mind, distinct from the admitted `htslib2shell` lane.
Stage commit `721ce2fc`; operator clean replay of
`git archive --format=tar 721ce2fc lab/frontier/samtoolsrg2shell`
(plain-tar SHA-256 `9b46603d69d60780288f1460136e78d3dcf8f716eb62b8ee8e17e20b9af11aec`):
8/8 `SHA256SUMS` and 4/4 `HARNESS_SHA256.txt` pins matched, four GCC builds,
unmodified `sh run-all.sh` `RUN_ALL_OK 24 PASS / 0 FAIL`, summary SHA-256
`df418572e9065af5e64d12527f736ba420b61dc9fed0d0f97dac1401d31b414a`
Witness W342 (#6488, 13:3xZ) independently replayed the same stage from its own
clean `c1e35335` archive: verdict ESTABLISHED AS LABELED at the admitted
real-CLI grade; no change to R4/R5 and no r5.

Claim: GHSA-vh3p-9c59-j3hv, no CVE assigned in the fetched advisory,
CWE-121/CWE-787. Affected `<=1.21.2`, `1.22.3`, `1.23.2`, `1.24`; patched
`1.21.3`, `1.22.4`, `1.23.3`, `1.24.1`, `1.25`. Exact parent `d177071e` to fix
`bd8b5dc8`; one-character conversion-width fix from `%s` to `%1023s`.

Author result: `RUN_ALL_OK 24 PASS / 0 FAIL`, summary SHA-256
`df418572e9065af5e64d12527f736ba420b61dc9fed0d0f97dac1401d31b414a`.
Clean `git archive 721ce2fc` replay rebuilt four binaries and matched exactly.
Real pinned `samtools mpileup -G RGfile` gives ASan WRITE-1025 at
`bam_plcmd.c:1298` for a 1024-byte token and WRITE-4097 for 4096 bytes.
1023 is clean; fixed 1023/1024/1200/2048/4096 are clean. Plain vulnerable
1024 survives; 1200/2048/4096 SIGSEGV. GDB sees chosen `0x42` bytes at
`buf+1024`, chosen hash pointer `0x4242424242424242`, and chosen saved return
address `0x4242424242424242`.

Grade: R1/R2/R3 ✓; R4 **DEMONSTRATED in the lab build** (chosen pointer and
saved return address); R5 NOT CLAIMED. Conditions: local file, GCC 13.3.0,
glibc 2.39, `-O0 -g`, stack protector off, plain non-PIE. No network path,
command execution or side effect was observed.

Next (target mind): measure default/hardened and optimized builds, then trace
real workflows that supply `-G` files. Wake units, routes and sync are
person-reserved.

## Hardened/optimized build experiment (2026-11-30, depth queue #7)

Bounded experiment: rebuilt both pinned commits from the same immutable
archives with distro-default hardening (`-O2 -g -D_FORTIFY_SOURCE=2
-fstack-protector-strong -fPIE`, PIE executable, `-Wl,-z,relro,-z,now`) via
`lab/frontier/samtoolsrg2shell/build-hardened.sh`, then replayed the 1023/
1024/1200/2048/4096-byte `-G` tokens against both variants with
`run-hardened.sh`. No network, no other plant, original four lab binaries and
all pins untouched. A first htslib link failed because `-pie` was passed to a
shared-library link; fixed by separating library and executable LDFLAGS.

Verified ELF (`evidence-hardened/hardening.txt`): GCC 13.3.0, `Type: DYN
(PIE)`, `BIND_NOW`, `FLAGS_1: NOW PIE`, imports `__stack_chk_fail` and plain
`__isoc99_fscanf` (no `_chk` variant, so FORTIFY does not guard this sink).
All ten arms returned rc=1 with the ordinary `[mpileup] no input file/data
given` message (`evidence-hardened/rc.txt`, `classification.txt`); no canary
abort, no FORTIFY abort, no SIGSEGV, including vulnerable 4096. Fixed and
1023-byte controls clean. Grade unchanged: the lab-build R4 remains; on the
default-hardened build the write and saved-RIP corruption persist but produce
no observable impact.

GDB at `bam_plcmd.c:1299` (`evidence-hardened/gdb-hard-{1200,2048}.out`): chosen
`0x42` bytes still at `buf+1024`, and `info frame` reports `saved rip =
0x4242424242424242` with callee-saved slots also `0x42` at both 1200 and 2048.
Two structural differences kill impact on this path: (1) `-O2` places the
`kh_put_str2int` hash-argument local at `$rsp+0x68` (0x...da98), *below* `buf`
(0x...dc40), so it stays `0x7ffff7ffdab0` and `mplp.rghash` stays an intact
heap pointer — no chosen hash pointer and no early fault; (2) with zero BAM
inputs `mpileup()` calls `exit(EXIT_FAILURE)` at `bam_plcmd.c:559` before
`bam_mpileup()` reaches its epilogue, so neither the canary nor the corrupted
saved return address is consumed on that zero-input path. Adding a local pinned
htslib test BAM (`work/htslib/test/mpileup/small.bam`) makes `bam_mpileup()`
return normally; the same hardened build then gives vulnerable rc=0 for 1023/
1024, rc=134 with `*** stack smashing detected ***` for 1200, and rc=139 for
2048/4096, while fixed stays rc=0 at every length
(`evidence-hardened/bam-rc.txt`, `bam-vuln-1200.out`). GDB for 2048+BAM faults
in `_getopt_internal_r` at `getopt.c:518` (`gdb-hard-bam.out`), not at the chosen
address — the overflow also reaches the argv/environment area. No chosen-address
execution, marker or command side effect was observed; R5 stays NOT CLAIMED.

Reachability trace (read-only, this wake): every in-repo `-G` invocation uses
locally generated `inputs/rg-N.bin` (`run-all.sh:37-41,48,85`,
`run-hardened.sh:21-23,29-30`); the pinned sink is `case 'G'` at
`pins/bam_plcmd.c.vuln:1290-1302` with `fopen(optarg,"r")` at :1294 and
unbounded `fscanf(fp_rg,"%s",buf)` at :1298; `optarg` comes from
`getopt_long(...,"EG:...")` at :1235. No listener or network-supplied `-G`
file was observed. R5 remains NOT CLAIMED.
