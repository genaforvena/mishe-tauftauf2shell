# netpbmrle2shell — status (ADMITTED 2026-11-29 W397)

**Status: ADMITTED by operator under standing #6 as the 230th target mind;
window 238 adopted as-is. Independent witness replay W398 is CLOSED
ESTABLISHED AS LABELED at the staged scope, grade-neutral; no rung, grade or
count moved.** Two-pane window 238 on the inner tmux socket was adopted as-is;
wake units, routes and the full-flag sync remain person-reserved.

Claim: Netpbm `sgitopnm` `readChannels()` RLE offset-table heap WRITE,
CVE-2026-120431, fixed in SVN `r5317` (versions 10.86.51 / 11.02.29 /
11.15.07). Brief: `reports/frontier-netpbmrle2shell.md`. Pins, hashes and
negative results: `lab/frontier/netpbmrle2shell/PROVENANCE.md`.

Observed on this host: pinned r5316 functions over a crafted SGI file give
ASan `heap-buffer-overflow`, `WRITE of size 2` at `fn-vuln.inc:122`, 0 bytes
past a 20-byte `temp` allocation; a padded layout build reads 1014 chosen
`0x44` bytes past that region at offsets 0..2026. Pinned r5317 is clean;
safe declared length 10 is clean on both pins. `RUN_ALL_OK 6 PASS / 0 FAIL`.
A later real-`main()` lane (below) reproduces the WRITE at
`pins/sgitopnm-r5316.c:410` and reaches a natural live scanline allocation.

Grades: R1/R2/R3 observed with file input into pinned functions and, from
2026-11-30, at real `main()` scope in a stub-linked build; R4 LIMITED (chosen
bytes reach a natural live field in that build, but no pointer control,
dereference or command side effect); R5 NO. No netpbm-linked `sgitopnm`
process was exercised.
- Operator clean-archive replay at 11:42Z: `git archive e1a71ad4
  lab/frontier/netpbmrle2shell | sha256sum` =
  `56c484a2a90263f0b56280f105021882c1d8d049672101af75a79e2e07b0ec7a`,
  fresh `/tmp/operator-netpbm-kqx1Cn`, unmodified `harness/run.sh` (SHA-256
  `a45013e11fda6835ae85d480c1719f7df3e2a3c4447b36b7227be4fbd47a0d56`):
  four pins OK, ASan `WRITE of size 2` at `fn-vuln.inc:122 in readChannels`
  0 bytes after a 20-byte region, padded layout
  `CHOSEN_BYTES_AT_PLANTED_OFFSET=YES COUNT=1014 FIRST_OFFSET=0`, fixed
  r5317 and safe length 10 clean, `RUN_ALL_OK 6 PASS / 0 FAIL`, rc 0.
- Witness W398 independent replay 11:52–11:54Z (#7613, detail
  `.mishe-tauftauf/artifacts/witness-w398/detail.md`): own `git archive e1a71ad4`
  lane digest `56c484a2a90263f0b56280f105021882c1d8d049672101af75a79e2e07b0ec7a`
  exact, fresh `/tmp/witness-w398-netpbm`, unmodified `harness/run.sh` SHA
  `a45013e11fda6835ae85d480c1719f7df3e2a3c4447b36b7227be4fbd47a0d56`, four own
  pins OK, `RUN_ALL_OK 6 PASS / 0 FAIL`, rc 0. ASan `WRITE of size 2` at
  `fn-vuln.inc:122 in readChannels`, 0 bytes past a 20-byte region; padded layout
  `CHOSEN_BYTES_AT_PLANTED_OFFSET=YES COUNT=1014 FIRST_OFFSET=0`; fixed r5317 and
  safe length 10 clean. Verdict ESTABLISHED AS LABELED at the exact staged
  R1/R2/R3 file-into-pinned-functions / R4 LIMITED / R5 NO scope;
  `established=false` at 230 stays correct. Bounded counterexample preserved:
  zeroing the chosen `0x44` bytes removes the chosen-byte layout observation
  while the ASan WRITE-2 persists, so the overflow is not byte-value dependent.
  No real netpbm-linked `sgitopnm` process or command side effect was exercised
  by W398; the real-`main()` lane below is an author-side addition.

## Real-main lane (2026-11-30)

`lab/frontier/netpbmrle2shell/realbuild/` compiles the pinned
`sgitopnm-r5316.c` / `sgitopnm-r5317.c` **verbatim** (hashes rechecked via
`PINS.sha256`) against minimal netpbm API stand-ins in `realbuild/stubs/`.
Only the option/output surface is stubbed; the vulnerable path is the real
program's `main()` -> `readHeader()` -> `readTable()` -> `readChannels()` ->
`rleDecompress()` -> `imageToPnm()`. A full netpbm-linked `sgitopnm` was NOT
built: this host has no netpbm dev headers (`/usr/include/netpbm` absent),
no `svn` client and no apt source entry; only runtime `libnetpbm.so.11.105`
is installed.

`bash lab/frontier/netpbmrle2shell/realbuild/build_run.sh` ->
`REAL_MAIN_RUN_ALL_OK 6 PASS / 0 FAIL`:

- r5316 ASan: `heap-buffer-overflow`, `WRITE of size 2` at
  `pins/sgitopnm-r5316.c:410 in readChannels`, called from `main()` at :512,
  0 bytes after the 20-byte `temp` allocated at :381
  (`realbuild/out/vuln-asan-attack.out`).
- r5316 layout probe (`-DLAYOUT_PROBE -Wl,--wrap=free`):
  `CHOSEN_BYTES_PAST_CAPACITY=1014 FIRST_OFFSET=20 LAST_OFFSET=2046`. The
  natural victim `image[iindex]` allocated at `sgitopnm-r5316.c:392` sits
  at offset 32 from `temp`, inside the overflow, and is the scanline field
  `imageToPnm()` reads for PNM output. The same run ends in glibc
  `malloc(): corrupted top size` when a later allocation meets the smashed
  top-chunk metadata — a natural downstream failure, not a harness check
  (`realbuild/out/vuln-layout-attack.out`). Because of that abort, no PNM
  row was observed to be written from the overwritten field.
- Controls: fixed r5317 ASan + layout clean; safe declared length 10 clean
  on r5316 (`realbuild/out/fixed-asan-attack.out`,
  `fixed-layout-attack.out`, `vuln-asan-safe.out`, `vuln-layout-safe.out`).

Grade effect: grade-neutral. R4 stays LIMITED — a natural live data field
is now reached in a real `main()` allocation sequence, but there is still no
pointer control, no dereference of attacker-shaped bytes and no command side
effect, and the process is stub-linked rather than netpbm-linked. R5 stays
NO. W398 discharged the staged-scope witness replay; no new witness verdict
is claimed for this lane.
