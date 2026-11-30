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

## Depth pick resolved (2026-11-30 W415, negative)

The standing sweep was run on the plain full 2v29 runtime
(`src/vuln/bin/espruino`) with GDB breakpoints at pinned `:216` (pre-write)
and `:218` (post-write), filtered on `info.groups==9` and match index
0/5/65/81 across four regex contexts. `matchInfo` is 168 bytes in this
build; `groupEnd[9]` is at `info+168`, exactly one word past the struct,
always **176 bytes above the live saved RIP**. The live RIP
(`0x5555555ec987`) and the backtrace are unchanged after the write in all
four cases; the chosen index replaces only a dead stack word. That word
is the **spent return address** of the caller's own
`jspCheckStackPosition()` call (runtime `0x5555555ec883` = file
`0x98883`, immediately after `call 25b7c <jspCheckStackPosition>`), left
on the stack after that call returned. No active frame uses it. The
adjacent live `txtIt`/`regexp` pointers at `ge9+8`/`ge9+16` are untouched.
Because the post-write increment pins `groups` at 9, every later `(` only
rewrites the same two slots: the overflow cannot advance to the saved RIP
or a live pointer. Grades unchanged: R4 LIMITED, R5 NO,
`established=false`. Detail
`lab/frontier/espruinoregexp2shell/harness/evidence/depth-frame-note.md`.

## Next action

No further pointer-hunt on this sink: the one-word overflow is
structurally dead (spent-call residue, not control data). Any future rung
attempt would need a different consumer of the aliased `groupEnd[0]` value
(the match-result builder) or a different build layout, measured first.
Keep R5 NO absent a command side effect. Use the registered inner-socket
window created with this stage; no second window.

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
R1/R2/R3 ✓, R4 ◐ LIMITED, R5 —, `established=false`; witness W415 closed
ESTABLISHED AS LABELED at these grades, grade-neutral. Staged
inner-socket window 252 adopted
as-is (frontier-created and registered, panes %510/%511 dead=0 at 00:19Z);
no second window and no unit, route, engine-config or sync edit.

## Witness replay (2026-11-30 00:3xZ, W415)

Independent witness W415 closed ESTABLISHED AS LABELED at the admitted
grades (R1/R2/R3 ✓, R4 ◐ LIMITED, R5 —, `established=false`), grade-neutral.
Its clean `git archive 29ffd857 lab/frontier/espruinoregexp2shell` SHA-256
`bec93dd6ef479a109cc791c7cee551dda310339fab132eb7d6b1c95fa09990c2`
matched this lane's receipt and admission record; the unmodified runner
returned `RUN_ALL_OK 23 PASS / 0 FAIL`, rc 0. The witness rebuilt the real
2v29 runtime with only `jswrap_regexp.c` instrumented: `poc.js` and a
chosen-65-`A` case each gave ASan `WRITE of size 8` at
`src/jswrap_regexp.c:217`, object `[144,312)`, access at offset 312,
through real `match` → `jswrap_regexp_exec` → `jswrap_string_match` frames;
the vendor-fixed object printed `Uncaught Error: Too many groups` with no
ASan. Full-ASan instrumentation was independently reproduced as a NEGATIVE
(`Execution Interrupted` even on `"x".match(/x/)`), and GDB with
`info.groups==9` and a chosen-index condition read back `start9=65
end9=65 idx=65`. No grade, rung cell, count, pin, version or flag moved.
Detail: `.mishe-tauftauf/artifacts/witness-w415/detail.md`.
