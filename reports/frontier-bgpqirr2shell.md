# Frontier brief — bgpqirr2shell (CVE-2026-138151)

Status 2026-11-28 W382: **ADMITTED** (operator standing #6, 226th declared
target mind). A pinned, unmodified `bgpq4 1.16` client
gets an ASan-confirmed heap overflow (`WRITE of size 234` past a 1-byte
allocation) at the real wire parser. R1/R2/R3 are measured on that real path.
R4 is **LIMITED to chosen bytes at chosen heap offsets**: a non-fortified
plain build's live heap contains the wire-chosen pattern past the 1-byte
allocation immediately after the vulnerable `memcpy`, observed in GDB; no
pointer, saved RIP or control flow is controlled. R5 **NOT CLAIMED**: this is
a client-side parser, not a remote service executing a command.

Harness `lab/frontier/bgpqirr2shell`, commands
`bash harness/build.sh && bash harness/run-all.sh`, result
`RUN_ALL_OK 18 PASS / 0 FAIL`. All evidence is in that lab directory;
the exact build, pins and negative results are in `PROVENANCE.md`.
Clean `git archive` replay at commit `cecd642e` (archive SHA-256
`5738f464…`) rebuilt all four variants from the tracked tarballs and
returned `RUN_ALL_OK 18 PASS / 0 FAIL` at 18:37Z; see `REPLAY.md`. This is an
author replay, not witness acceptance.
Independent operator clean replay from `git archive cecd642e` rebuilt all
four variants (`BUILD_ALL_OK`); three `run-all.sh` runs gave 16/18 (GDB
`TAUF` probe aborted with `free(): invalid size` before the breakpoint),
then 18/18 and 18/18. Grades and rung cells unchanged; witness replay owed.

## Verified ground truth

- CVE-2026-138151, CNA VulnCheck, published 2026-11-28, CWE-190 (integer
  overflow), CVSS v4.0 8.2 (`AV:N/AC:H/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/...`).
  Affects bgpq4 < 1.17; fixed in 1.17.
  https://www.vulncheck.com/advisories/bgpq4-before-1.17-heap-buffer-overflow-via-irrd-a-len-reply-handling
- Upstream PR https://github.com/bgp/bgpq4/pull/141; fixes
  `a232916868d1422edfc7fd5e0a00edd02c80c79a` (bound `A<len>` to 256 MiB,
  reject wrap in both paths) and `37a3adb76f18a800efa6bb02848fbfd6458512e5`
  (treat `strtoul` `ERANGE` as invalid). Release notes
  https://github.com/bgp/bgpq4/releases/tag/1.17.
- Credit in the advisory: Deus Rex, Dickson Wu. The described attack is a
  malicious IRR server or a tampered plaintext TCP connection announcing
  `ULONG_MAX`/`-1` as the reply length.
- Pins (SHA-256 in `PINS.sha256`): vulnerable source tag `1.16` tarball
  `c228e44b…`, fixed tag `1.17` tarball `f420e82d…`, both fix patches
  `32475c0c…` and `da6e4786…`. No released fixed version was assumed beyond
  the 1.17 tarball; 1.17 contains both upstream commits.

## Source-bound mechanism

Pinned `expander.c:722-728` (pipelined path `bgpq_read`, default):

```c
unsigned long offset = 0;
unsigned long togot = strtoul(response + 1, &eon, 10);
char *recvbuffer = malloc(togot + 2);
...
memset(recvbuffer, 0, togot + 2);
```

For `A18446744073709551615\n`, `togot == ULONG_MAX`, so `togot + 2` wraps to
`1` and `malloc(1)` succeeds. The buffered branch at `expander.c:751-754`
then copies every byte after the newline into that 1-byte allocation:

```c
memcpy(recvbuffer, eon + 1, off - ((eon + 1) - response));
offset = off - ((eon + 1) - response);
```

`response` is a 256-byte static buffer, so a single TCP write of
`A18446744073709551615\n` plus body yields a bounded, attacker-chosen copy of
up to ~234 bytes into the 1-byte chunk. The non-pipelined path
(`bgpq_expand_irrd`, `-T`, pinned `expander.c:932`) stores the same parsed
value in a signed `long`, so it becomes `-1`; the comparison and `memcpy`
there use a huge length. This lane exercises the default pipelined path.

The fix rejects `togot > 256 MiB` before allocation and checks `errno` after
`strtoul`; the pinned 1.17 build prints
`A-code length 18446744073709551615 invalid or too large (max 268435456)`
and exits 1 without allocating.

## Local experiment and observed bytes

- Both versions were bootstrapped/autoconfigured from the untouched pinned
  tarballs with `CFLAGS='-O1 -g -fsanitize=address -fno-omit-frame-pointer'`
  (`ASan`) and `-O0 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0` (plain). A third
  plain build with distro-fortified `memcpy` was kept as a negative control.
- `harness/fake_irrd.py` binds **only** 127.0.0.1, answers `!!`, `!n`, `!a`,
  `!s` with `C\n`, and answers the AS-SET query `!iAS-W382,1` with
  `A18446744073709551615\n` plus 512 chosen bytes. Recorded client queries:
  `[b'!!\n', b'!nbgpq4 1.16\n', b'!a\n', b'!sTEST\n', b'!iAS-W382,1\n']`.
- Vulnerable ASan, marker bytes `TAUF`: `AddressSanitizer:
  heap-buffer-overflow`, `WRITE of size 234`, `0 bytes after 1-byte region
  [0x5020000000d0,0x5020000000d1)`, stack `memcpy` → `bgpq_read
  expander.c:753` → `bgpq_expand expander.c:1263` → `main main.c:775`;
  allocation at `expander.c:728`. Raw `evidence/vuln-wrap-asan`, rc 1.
- Fixed 1.17 ASan: rejects the same reply before allocation; no ASan report;
  rc 1 with the exact error above. Safe `A0\n` + `C\n` replies are
  ASan-clean on both vulnerable and fixed builds (rc 0).
- Plain non-fortified build, GDB breakpoint immediately after the vulnerable
  `memcpy` (`expander.c:754`; `tbreak *($pc+0x35)` stops at `:755`):
  `RECVPTR=0x5555555724e0` and the first 48 bytes are
  `54 41 55 46` repeated (`TAUF`). Repeating the wire with marker `ABCD`
  instead gives `41 42 43 44` repeated at the same offsets. The bytes follow
  attacker-chosen TCP payload bytes at offsets 0..47 of the 1-byte
  allocation; offsets 1..47 are out of bounds. Raw dumps
  `evidence/gdb-tauf`, `evidence/gdb-abcd`.
- `RUN_ALL_OK 18 PASS / 0 FAIL`, including four pins, three builds, five
  ASan sink checks, two fixed/safe controls and four chosen-byte checks.

## Preserved negatives and harness corrections

- First server draft answered the AS-SET query with the attack body before
  finishing source negotiation. `sx_report()` then `%s`-formatted a 256-byte
  stack VLA filled with non-NUL chosen bytes and ASan reported an unrelated
  `dynamic-stack-buffer-overflow` READ at `sx_report.c:66`. Cause: harness
  reply ordering, not the CVE; corrected by a stateful per-line responder.
- A first "safe" body of 32 chosen bytes was not valid IRR data: both
  vulnerable and fixed builds SEGV'd at a NULL callback in `bgpq_expand`.
  Harness defect, not a differential; corrected to an empty `A0` result plus
  `C` terminator, which exits 0 on both builds.
- The distro-fortified plain build aborts with `*** buffer overflow
  detected ***` inside the fortified `memcpy` before any chosen byte is
  stored. Physical heap bytes were therefore observed in an explicitly
  non-fortified plain build. This is an instrumentation/layout condition,
  not a claim that typical distro binaries are silently exploited.
- ASan puts chosen bytes in poisoned redzone, not in a live adjacent object;
  the R4 claim rests on the GDB plain-build dump only.

## Rung assessment and tractability

- R1: deterministic — one loopback TCP reply with a ULONG_MAX `A<len>`.
- R2: source-visible allocation/copy length mismatch (wrap from `ULONG_MAX+2`
  to 1) and observed ASan state failure.
- R3: ASan `WRITE of size 234` from an unmodified pinned client through the
  real network parser, with both allocation and write frames pinned.
- R4 **LIMITED**: wire-chosen bytes at wire-chosen offsets past a real heap
  allocation in a plain build, observed in GDB immediately after the copy.
  No live neighboring object, pointer, GOT/IP or control-flow target is
  demonstrated, and the copy also damages glibc metadata (plain build later
  aborts with `free(): invalid size` when allowed to continue).
- R5 **NO**: client-side parse of an IRRd reply; no remote command execution.

Tractability is high: small C code base, public fixed release, plaintext
protocol reproducible entirely on loopback, no authentication needed. The
main limitation is the consumer layout — a 1-byte heap chunk with chosen
bytes spilling into allocator metadata; whether a useful live object can be
placed there is UNKNOWN and needs grooming.

## Cheapest next experiment

In the plain non-fortified build, groom the heap so a live object of interest
follows the 1-byte `recvbuffer` chunk, then dump that object after the copy;
compare with the fixed build. If no useful victim appears, keep R4 LIMITED.
Do not attempt off-loopback IRR servers or external probing: the fake IRRd
already reproduces the exact wire bytes.

## Duplicate screening

Checked `reports/frontier-*.md`, `reports/*status.md`, lab directory names and
the frontier wall's do-not-duplicate list: no existing lane owns bgpq4 or
CVE-2026-138151. `mini-snmpd` and other SNMP lanes are unrelated protocols.
The operator's DM #7407 claim on Exim CVE-2026-137702 was left alone.
