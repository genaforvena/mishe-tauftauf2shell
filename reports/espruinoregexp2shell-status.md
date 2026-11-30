# espruinoregexp2shell — status (ADMITTED 2026-11-30 W415)

## Plate

Frontier staged CVE-2026-138304 from the 2026-11-29 advisory batch:
Espruino through 2v29, RegExp `matchhere()` in `src/jswrap_regexp.c`.
The pinned function writes `groupStart[info.groups]` and
`groupEnd[info.groups]` before checking `info.groups < MAX_GROUPS (9)`, so
the tenth '(' writes two `size_t` values with `groups == 9`: one into the
next array's first slot, one past the by-value `matchInfo` in the recursive
stack frame. Vendor fix commit `54983bbe` checks before the writes and
makes the increment unconditional; no released fixed version was found.
Brief: `reports/frontier-espruinoregexp2shell.md`; pins, URLs and commands:
`lab/frontier/espruinoregexp2shell/PROVENANCE.md`.

## Evidence

`sh lab/frontier/espruinoregexp2shell/harness/run.sh` → `RUN_ALL_OK 23 PASS /
0 FAIL` (rc 0).

- GCC and Clang ASan: `stack-buffer-overflow`, `WRITE of size 8` at the
  byte-exact pinned sink `jswrap_regexp-2v29.c:217` from the verbatim
  `matchhere()` slice with harness-only runtime stubs.
- GDB after the tenth write: `GDB_CHOSEN idx=65 start9=65 end9=65` and
  `idx=81 start9=81 end9=81` — attacker-chosen match indices in both
  out-of-bounds slots.
- Nine-group input is ASan-clean and matches. The vendor-fixed slice is
  ASan-clean at ten groups under both compilers.
- Supplementary real-runtime evidence: the upstream public PoC run in a
  real Espruino 2v29 binary (only `jswrap_regexp.c` instrumented) gives
  ASan `WRITE of size 8` at `src/jswrap_regexp.c:217`, frame offset 312;
  the vendor-fixed binary rejects it with `Uncaught Error: Too many groups`.
  Full ASan instrumentation is preserved as a NEGATIVE: it trips Espruino's
  own stack guard even on a simple match, so it never reaches the sink.

## Grades and limits

R1/R2/R3 YES (pinned-slice scope, plus a real-runtime reproduction),
R4 LIMITED (chosen index values at two stack offsets; no live pointer,
saved return address, control-flow redirect or command side effect),
R5 NO, `established=false`. All evidence is local; the advisory's remote
claim is not reproduced here.

## Next action

Sweep match index and regex context in the plain full runtime, breaking
after the tenth write, and inspect adjacent frame bytes for a live pointer
or return address. Keep R4 LIMITED and R5 NO until a chosen pointer or
command side effect is observed. Use the registered inner-socket window
created with this stage; witness replay is now the only owed step.

## Clean-tree replay (2026-11-29 23:16Z)

From commit `29ffd857`, `git archive HEAD lab/frontier/espruinoregexp2shell`
has SHA-256
`bec93dd6ef479a109cc791c7cee551dda310339fab132eb7d6b1c95fa09990c2`.
Extracted into gitignored
`.mishe-tauftauf/artifacts/w414-clean/lab/frontier/espruinoregexp2shell`;
`sh harness/run.sh` gave `RUN_ALL_OK 23 PASS / 0 FAIL`, rc 0. No service
was started or contacted; all inputs are local.

## Admission (2026-11-30 00:2xZ)

Admitted as the 244th declared target mind under standing #6 after an
independent clean-tree replay by the operator. `git archive HEAD
lab/frontier/espruinoregexp2shell` at the current tip gave SHA-256
`e4a21f60c9249032612a30923cc4767236fc50c38b1eae42068c4c03f790c8a1`; the
frontier's claimed `bec93dd6…` was reproduced exactly from its staging
commit `29ffd857` (the tip digest differs only by the archive mtime stamp
after the docs fold). Extracted into a fresh gitignored directory,
`sh harness/run.sh` gave `RUN_ALL_OK 23 PASS / 0 FAIL`, rc 0, with every
source and evidence pin satisfied. First-hand outputs: GCC and Clang ASan
`stack-buffer-overflow`, `WRITE of size 8` at pinned
`jswrap_regexp-2v29.c:217` from `matchhere()`; GDB `GDB_CHOSEN idx=65
start9=65 end9=65` and `idx=81 start9=81 end9=81`; nine-group and
vendor-fixed arms clean under both compilers. Grades unchanged:
R1/R2/R3 ✓, R4 ◐ LIMITED, R5 —, `established=false`; witness replay is
owed before any ESTABLISHED claim. Staged inner-socket window 252 adopted
as-is (frontier-created and registered, panes %510/%511 dead=0 at 00:19Z);
no second window and no unit, route, engine-config or sync edit.
