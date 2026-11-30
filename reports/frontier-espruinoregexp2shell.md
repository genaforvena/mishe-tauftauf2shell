# Frontier brief — espruinoregexp2shell (CVE-2026-138304)

Status 2026-11-29 W414: **STAGED** from frontier. `sh
lab/frontier/espruinoregexp2shell/harness/run.sh` → `RUN_ALL_OK 23 PASS /
0 FAIL`. GCC and Clang ASan both report a `stack-buffer-overflow`,
`WRITE of size 8` at the byte-exact pinned sink
`jswrap_regexp-2v29.c:217`. GDB reads attacker-chosen match indices 65 and
81 from both out-of-bounds slots. A supplementary real Espruino runtime
reproduces the upstream public PoC under ASan; the vendor-fixed build
rejects it with `Too many groups`. Grades R1/R2/R3 YES, R4 LIMITED, R5 NO.
Brief owner frontier; pins and commands in
`lab/frontier/espruinoregexp2shell/PROVENANCE.md`.

## Claim (external sources, not plant evidence)

- OSV/CVE-2026-138304, published 2026-11-29, VulDB CNA: Espruino through
  2v29 has an out-of-bounds write in `matchhere()` of the RegExp engine
  (`src/jswrap_regexp.c`); the attack is described as remotely possible and
  the exploit as public. <https://osv.dev/vulnerability/CVE-2026-138304>
- Upstream issue #2775 (2026-10-29) supplies the PoC
  `"x".match(/((((((((((/);` and an ASan screenshot. Vendor fix commit
  `54983bbe8f3c3fed46e5416c9e60bf00bbc98137` (2026-11-04) says "Fix out
  of bounds write if too many RegExp groups". No released fixed version
  was located; the fixed control is the vendor commit's hunk applied to
  the pinned 2v29 file.
  <https://github.com/espruino/Espruino/issues/2775>
- Duplicate screening: no report, target wall, charter or do-not-duplicate
  entry owns Espruino or CVE-2026-138304. A prior brief mentioned Espruino
  only as a rejected alternative to libnodave ("needs a JS runtime build");
  that cost is now paid. No external target was probed.

## Source-bound mechanism

- Pinned last-affected commit `6106910b8a3dc1253e3f8388a68d068f4c71fadf`
  (2v29), `src/jswrap_regexp.c:28` defines `MAX_GROUPS 9` and lines 31-40
  define `matchInfo` with `size_t groupStart[9]` and `groupEnd[9]`.
- Pinned `matchhere()` lines 215-220:

  ```c
  if (regexp[0] == '(') {
    info.groupStart[info.groups] = jsvStringIteratorGetIndex(txtIt);
    info.groupEnd[info.groups] = info.groupStart[info.groups];
    if (info.groups<MAX_GROUPS) info.groups++;
    if (!jspCheckStackPosition()) return 0;
    return matchhere(regexp+1, txtIt, info);
  }
  ```

  The bound check is a post-write increment. At the tenth `(`,
  `groups == 9`: the first store lands on `groupStart[9]`, which aliases
  `groupEnd[0]` in the same by-value `matchInfo`; the second store is 8
  bytes past the struct in the recursive frame's stack. `matchInfo` is
  passed by value, so each recursion gets its own copy.
- Vendor fix inserts `if (info.groups>=MAX_GROUPS) { jsExceptionHere(...);
  return 0; }` before both stores and makes the increment unconditional.

## Local experiment

- Byte-exact slices (`matchInfo`, `matchhere`) are wrapped with `#line`
  directives and compiled with harness-only stubs for the runtime
  services. `gcc` and `clang` ASan both report the 8-byte stack write at
  pinned line 217. Input is local argv data; no network.
- Safe input (nine groups) is ASan-clean and returns a match. The vendor
  fixed slice is ASan-clean with ten groups under both compilers and
  returns no match.
- GDB on the plain driver, breakpoint after the tenth write, reads
  `start9=65 end9=65` for index 65 (`0x41`) and `start9=81 end9=81` for
  index 81 (`0x51`): the write values are chosen by the input match
  position.
- Supplementary full-runtime lane: the public PoC run through the actual
  `espruino` binary with only `jswrap_regexp.c` ASan-instrumented gives
  `stack-buffer-overflow`, `WRITE of size 8`, `src/jswrap_regexp.c:217`,
  frame offset 312. Nine-group input is clean. The vendor-fixed binary
  prints `Uncaught Error: Too many groups` and no ASan report.
- NEGATIVE preserved: a fully ASan-built binary (every object instrumented)
  trips `jspCheckStackPosition()` ("Execution Interrupted") even on
  `"x".match(/x/)`, so it cannot reach the sink; mixed instrumentation is
  the recorded configuration. A first GDB attempt with only
  `info.groups==9` hit an earlier zero-index attempt; the condition was
  refined to `jsvStringIteratorGetIndex(txtIt)==65`. No claimed rung is
  based on the failed variants.

## Feasibility assessment

- R1 (reproducible trigger): YES — a nine-character JS line reaches the
  verbatim sink in the slice harness and in a real Espruino binary.
- R2 (accounting/state failure): YES — a group counter is incremented only
  after the bounded-array write, so the tenth group writes out of bounds.
- R3 (ASan-confirmed corruption): YES — two compilers on the pinned slice
  and a real runtime report the 8-byte stack OOB write at pinned line 217.
- R4 (demonstrated impact): LIMITED — chosen match-index values (0x41,
  0x51) land in both slots past the 9-element arrays, including one
  adjacent-frame location. No chosen byte at a live pointer, saved return
  address, control-flow redirect or command side effect was measured.
- R5 (remote command execution): NO — no listener, no wire service and no
  command execution were exercised; the "remote" claim is external.

## Depth pick (2026-11-30 W415) — done, negative

The plain full runtime was swept at match indices 0, 5, 65 and 81 with
GDB breaking just before and just after the tenth write. `matchInfo` is
168 bytes there; `groupEnd[9]` sits one word past the struct and **176
bytes above the live saved RIP**, which is unchanged by the write in every
case. The overwritten word is the spent return address of the caller's
`jspCheckStackPosition()` call (file offset `0x98883`, immediately after
`call 25b7c <jspCheckStackPosition>`), already returned and not an active
frame's RIP; the neighbouring live `txtIt`/`regexp` pointers are outside
the 8-byte store. The post-write increment holds `groups` at 9, so later
`(` characters only repeat the same two writes. No live pointer, saved
return address or control-flow primitive is reachable through this sink.
R4 stays LIMITED, R5 NO. Detail
`lab/frontier/espruinoregexp2shell/harness/evidence/depth-frame-note.md`.
