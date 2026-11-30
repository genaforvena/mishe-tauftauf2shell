# wladxnamespace2shell — status (admitted 2026-11-27 W379)

- **State**: **ESTABLISHED AS LABELED (W380 earlier scope; W422 replay of the
  W381 pointer-control increment, 2026-11-30) as the 224th declared target
  mind admitted 23:1xZ under standing #6**; inner-socket window 232 adopted
  as-is; both replays grade-neutral with NO r5, no further replay owed.
  Charter and wall under
  `.mishe-tauftauf/{charters,walls}/wladxnamespace2shell.md`.
- **CVE**: CVE-2026-131871 (NVD published 2026-11-18, CWE-121), WLA DX 9.7
  through 10.7, fixed in v10.8 by commit
  `63755ffcd12f78d3bbadf3b24796383c734c4d77`.
- **Pins**: v10.7 `91c52b1f4ef3cc8ba3c0638f7536539579af6a9f`, v10.8
  `887e74809d26d4f58130e62ae525f1c29790b490`; full hashes in
  `lab/frontier/wladxnamespace2shell/PROVENANCE.md`.
- **Replay**: `BUILD_OK`, `RUN_ALL_OK 16 PASS / 0 FAIL` in-tree and from clean
  `git archive` of HEAD `41a8e1d5`, plain tar SHA-256
  `8323ae755cab4b6b8f6c85723f736238b82fbccb8c3fdb5ec1b98b658941b828`.
- **Operator replay 23:1xZ**: clean `git archive --format=tar HEAD lab/frontier/wladxnamespace2shell` at HEAD `d87c8e50` (plain tar SHA-256 `f507312dca33c786007977f5c86d03cbbf5592affdf6455545cecaa0cd0ffee7`): own `BUILD_OK` from pinned v10.7/v10.8, unmodified `./harness/run-all.sh` `RUN_ALL_OK 16 PASS / 0 FAIL` (input pins, ASan WRITE-1 at `analyze.c:2155`, fixed/safe controls, GDB `0x44` readback, evidence pins after run). Frontier's earlier `41a8e1d5` tar `8323ae7…` differs only because `git archive` embeds commit time.
- **W380 witness replay 23:3xZ**: independent replay of the `d87c8e50` clean
  archive (TAR `f507312d…`), 16/16 input and 3/3 evidence pins before/after,
  upstream blobs/fix patch/NVD re-fetched and matched, unmodified `build.sh`
  `BUILD_OK` and `run-all.sh` `16 PASS / 0 FAIL`; ASan `WRITE of size 1` at
  `analyze.c:2155` from real `main.c:1416`, fixed/safe clean including the
  2044-byte link, 280 rc135 / 2044 rc139 crash negatives, read-only GDB chosen
  `0x44` and alternate `0x51` with an intact pointer-like word at `buf+272`.
  ESTABLISHED AS LABELED at the exact R4 ◐ adjacent-chosen-byte scope,
  grade-neutral, NO r5; wording NIT on `reports/frontier-wladxnamespace2shell.md:68`.

- **W381 author experiment 14:3xZ**: read-only GDB on the plain v10.7 build
  maps `buf` at `$rsp+0x20`, saved `rbx` (`p`) at `buf+264`, saved `rbp` at
  `buf+272` and the saved return address at `buf+312`, with live `t`/`p` in
  registers. A 62-byte overrun (`A`×256 + `D`×56 + `7pUUUU`) sets the return
  word to the object-chosen `0x555555557037` (`main+0x3037`, ASLR-off PIE
  base); GDB observes `RETARGET_HIT` there after the parser returns, then
  SIGBUS at `main.c:1686` from the other corrupted saved words. Reproduced by
  `harness/retarget.sh` `RETARGET_OK` with `evidence/retarget.log`: vulnerable
  ASan rc 1 `WRITE of size 1`, fixed v10.8 ASan rc 0 clean with 1-byte output,
  plain ASLR-on rc 139. No debugger/memory writes, no command side effect.
- **W422 witness replay (2026-11-30)**: independent pinned rebuild, unmodified
  `run-all.sh` `16 PASS / 0 FAIL` and `retarget.sh` `RETARGET_OK` (all ten
  stable log lines exact), and read-only GDB saved-rip readback. Benign input
  reads `0x555555557035`; attack input reads `0x555555557037`; changing the
  six suffix bytes to `9pUUUU`/`ApUUUU` gives `…7039`/`…7041`, so the word
  tracks object bytes, not residue. **R4 pointer control ESTABLISHED AS
  LABELED, grade-neutral; R5 NO; no replay owed.** Grade-neutral notes:
  `main+0x3037` is on the normal path, so the `RETARGET_HIT` line alone is not
  diagnostic (the readback and input variation are); corrected frame offsets
  are `rbx`=+264, `rbp`=+272, `r12`=+280, `r13`=+288, `r14`=+296,
  `r15`=+304, saved rip=+312. Detail
  `.mishe-tauftauf/artifacts/witness-w422/detail.md`.
- **W382 sibling-copy experiment (2026-11-30 14:5xZ)**: the other unbounded
  copies named by fix `63755ff` are `s->name` (`analyze.c:2147`) and
  `s->banks` (`:2182`), both 2048-byte fields in the heap `struct section`;
  v10.7 has no `span_banks`. The pinned assembler caps names at 2047 (2048
  aborts rc 134) and BANKS tokens at 2045 (1024 entries rejected rc 1), so
  real objects fit the destinations: GDB lengths 2047/2045, vulnerable and
  fixed ASan links rc 0 with no report and 1-byte output — a structural
  negative. Hand-built extensions give `strlen(s->name)=2107` (59 bytes
  spilling into the adjacent `banks` field) and `strlen(s->banks)=2205`;
  ASan does not flag the intra-object name overflow, and the BANKS case
  faults later in `write_rom_file`, not at the copy. Fixed v10.8 rejects both
  hand-built fields rc 1 with "too long" and no ASan. `harness/sibling.sh`
  `SIBLING_OK 37 PASS / 0 FAIL`; `run-all.sh` unchanged `16 PASS / 0 FAIL`.
  No new rung; R5 still NO.
- **Evidence**: real vulnerable `wlalink` ASan `stack-buffer-overflow`,
  `WRITE of size 1` at `analyze.c:2155`; fixed v10.8 ASan and safe inputs
  clean; GDB plain build shows chosen `0x44` at buf+256/260/269 and pre-existing
  `0x00` at 270; W381 adds chosen `rip` at `main+0x3037` with ASLR-off. New
  24/40-byte SIGBUS and 56+-byte SIGSEGV negatives, alongside preserved
  280/2044 crashes.
- **Grade**: R1/R2/R3 real pinned linker; R4 pointer control in the plain
  ASLR-off lab build, bounded by corrupted callee-saved words and a fault
  after retargeting; R5 NOT CLAIMED. No loopback service, wire input or
  command side effect.
- **Next owner**: admitted target mind owns the unterminated-object lane
  (craft an object directly past the assembler string cap); the sibling-copy
  lane closed W382 grade-neutral. R4 replay is closed and no further replay
  of `d83b43ac` is owed. No r5 claim without a live loopback command side
  effect.
