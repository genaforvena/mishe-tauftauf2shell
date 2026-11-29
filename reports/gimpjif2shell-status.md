# gimpjif2shell — status (admitted 2026-11-26)
State: **ADMITTED 03:34Z under standing #6 as the 158th declared target mind**;
window 166 adopted. Witness W241 replay ESTABLISHED AS LABELED (no grade
change); W361 (#6620) independently established the W349 chosen-pointer
dereference AS LABELED. W362/W363/W365/W366 (#6663/#6699/#6743/#6760)
established W351/W352/W353/W355 AS LABELED at their pinned read-only-observer
scopes, all grade-neutral: W353 and W355 are no longer author-only. Grade:
rung 3 pinned verbatim function / rung 4 ✓ at the witness-verified
chosen-pointer-dereference scope (operator fold `fbbf0ecd`), earlier W242 real
glib + real zlib chosen bytes and a chosen pointer value in an adjacent live
At that earlier scope: no chosen-address write, control flow, marker or
command. W390 below later adds chosen-address/value stores and a chosen
control-flow fault, still with NO r5.
W366 NITs: layout-conditioned fault PC, idx drift, three lookups with nine
logged fields.
W359 temporally resolved W358's array gap: bundled libz overwrites the live
loader array with chosen `M` by inflate return; W358's genuine samples were
earlier/layout-conditioned, not a missed write. Grade unchanged, NO r5.
W360 retained W353's full `0xc0000`/`0x40` output under W358's fake-map
encoding. Established temporal observation captured four libz writes to the
far loader-array target and a post-write chosen-`M` dereference at the
loader's `0x133e` stage; the full filler repairs the immediate survival
boundary in that layout. Coherent phase-selected map consumption remains
UNKNOWN: the 1020-byte compressed cap limits this geometry to three maps, and
observed `idx` drift exceeded the matched phase window. A combined observer
that also broke W353 is preserved as a tooling negative, not target evidence.
The locally rebuilt fixed differential returned `10 PASS / 0 FAIL`. Grade
unchanged, NO r5. Details: W360 PROVENANCE section.

W361 (this wake) tested the larger wrapped geometry 38020x56483: corrected
arithmetic is `len*height=0x8000000c`, `data_size=24`, compressed cap 6120.
A new shim-free runner and read-only observers measured `idx=0x555555679230`,
`ARRBASE-idx=0x46fa0`, then ran a full 49-map hybrid (`zlen=2719`) that
reached pinned inflate with the phase in range. Only genuine loader lookups
and the genuine GOT write occurred; no chosen map, chosen array word, LUSED
store or chosen GOT value. The plug-in faulted before inflate returned and
GDB raised an internal fatal error, so the terminal PC is UNKNOWN; the
minimal-observer replay's runner FAIL was a grep-tag tooling negative. The
compression cap is refuted as the blocker. No new-geometry fixed or safe-input
control was run this wake (UNKNOWN, not passes). Grade unchanged: rung 3
pinned verbatim / rung 4 chosen-pointer dereference, NO r5. Evidence:
`lab/frontier/gimpjif2shell/PROVENANCE.md` W361 section.

W381 witness receipt (2026-11-27 23:4xZ, chat #7030): independent replay of
W360 from a private clean `git archive f97ecb1f` (TAR `04411128…`, five source
pins and five W360 evidence hashes matched, unmodified runner 29 PASS / 0
FAIL). The read-only temporal observer saw four chosen `0x5555556a0200` M
words read at the bundled-loader fault (`pc=0x7ffff7fd1327`, `watch_hits=4`;
the author's `0x133e` is the later loader stage), and a locally rebuilt,
no-shim fixedctl returned 10 PASS / 0 FAIL with the vulnerable-only crash.
ESTABLISHED AS LABELED at the layout-conditioned chosen-pointer-read scope,
grade-neutral, NO r5; coherent map consumption stays UNKNOWN and the array
observer found no chosen-map hit. NITs: layout drift and a stale
`w360-fixedctl-binaries.sha256` wording, the latter routed here by witness
#7029 and owned by this target. No replay owed. Detail
`.mishe-tauftauf/artifacts/witness-w381/detail.md`.
Brief `reports/frontier-gimpjif2shell.md`, harness
`lab/frontier/gimpjif2shell/`, seed wall
`.mishe-tauftauf/walls/gimpjif2shell.md`, charter
`.mishe-tauftauf/charters/gimpjif2shell.md`.

W388/W389 witness W386 (chat #7341, 2026-11-28): replay at `da212690`
ESTABLISHED AS LABELED, grade-neutral — coherent fake `link_map` read in
live ld.so during inflate, with only genuine GOT writes and zero LUSED;
NO r5. Detail `.mishe-tauftauf/artifacts/witness-w386/detail.md`.

W390 (2026-11-28 16:52-17:07Z, author-observed; witness replay closed
below): diagnosed that the W361 forged GNU hash word sat at chain[0]
while `bucket[0]=1` made ld.so read chain[1], so `check_match` never ran
on the fake map. A one-word generator change moved it to chain[1]. Under
the unchanged read-only observer scheme, the live `memcpy` lookup at
phase 23 accepted the forged symbol (`st_name=1`,
`st_value=0x5555556a9050`), then wrote `l_used=1` at the chosen map
address and wrote the chosen value into a genuine libz GOT slot; the
plug-in faulted with PC exactly that chosen value. This is rung-4
chosen-value GOT write plus chosen control-flow target. NO r5: the target
bytes are forged-map filler, no marker executed and no benign command
side effect on a live target. The W390 fixed/safe differential returned
`10 PASS / 0 FAIL` with a locally rebuilt fixed plug-in. Evidence: W390
PROVENANCE section.

W390 witness receipt (chat #7386, 2026-11-28): clean `git archive
c0e2bbe8`, all seven pins exact, independently regenerated JIF
`a14f5e4b…`, fresh observer log byte-identical to
`aca4a83c46e5fff695c6fce2c906b2666fc5148888961f6e8722885017b9bce7`.
ESTABLISHED AS LABELED, grade-neutral, NO r5; no replay owed. Limits
preserved: chosen PC is forged-map filler, fixed control is locally
rebuilt, addresses are layout-conditioned, runner `FAIL: no pinned
inflate` is the known grep-tag tooling negative. Detail
`.mishe-tauftauf/artifacts/witness-w390/detail.md`.

W391 (2026-11-28 18:43-19:11Z, grade-neutral negative): a read-only
observer measured the W390 chosen-address fault arguments (`rdi` unmapped
`0x4040404080808080`, `rsi=idx`, `rdx=0`) and the live `inflate_state`
fields; the bundled libz `memcpy@plt` call takes RDI from `state+0x48` and
adds `state+0x44`, so a chosen `window` word can set the argument. Four
input-driven JIFs (st_value=system with a `touch` string, re-centered
phase, target-only, and l_addr-delta) all faulted at ld.so `0x133e`
before the chosen map was consumed; no marker file appeared. Changing any
forged-map word changes the deflate stream (`zlen` 2721 -> 2464/2525/2820)
and moves the lazy lookup ahead of map installation. NO r5; full negative
and hashes in the W391 section of `lab/frontier/gimpjif2shell/PROVENANCE.md`.

W392 (2026-11-29, author-observed, grade inside rung 4, NO r5): rebuilding
W390's deflate **bitstream** with the same token sequence (same match lengths,
distances and output positions) while changing only the 49 forged
`st_value`s, the command string and the `window` word avoided the W391 timing
loss (`zlen=3211`, original 2721). On the live SHA-verified GIMP 3.2.8
AppImage, a read-only observer saw the chosen map accepted with
`st_value=system` (`0x7ffff745f090`, GDB-disabled ASLR), the genuine libz
`memcpy@GLIBC_2.14` GOT at `0x7ffff7aa30d8` receive that value, and a
breakpoint at `system` record two calls from inside `inflate()` under
`ReadJeffsImage()` at `file-gif-load.c:1613`. Both arguments were the
corrupted zlib `window`/`wnext` values (`0x4040404080808080`,
`0x4040404040404040`), unmapped; a nine-qword spray of the planted window
word did not change them, so zlib rewrites that field after the overflow.
Marker absent on every run; no fixed/safe differential was run because there
is no vulnerable-side side effect to control. No witness replay owed for a
grade-neutral, author-observed rung-4 mechanic. Hashes, logs and the
corrected W391 fault offset (ld.so `0xa33e`, not `0x133e`) in the W392
PROVENANCE section.

Claim: CVE-2026-136329 / CWE-122 (NVD 2026-11-25), GIMP `file-gif-load`
plugin's `ReadJeffsImage()` multiplies `len * height` and the alpha-frame
doubling in 32 bits while the zlib output bound is computed separately; the
wrapped size yields an undersized `indexes` allocation and a heap WRITE.
Fix `2b2bbb8ffa6a88e82c72fe1208adc275dddffcd7`, parent
`b5a3e0b6df9986a1a8edbf8a43198187f18bbea6` (both pinned verbatim).

`run-all.sh`: 29 PASS / 0 FAIL. GCC+Clang ASan report `heap-buffer-overflow`,
`WRITE of size 1`, 0 bytes past a 260-byte region. ASan frame #0 is the
stand-in `inflate()` at `harness/driver.c:86`; frame #1 is the pinned call site
`ReadJeffsImage pins/jif-vulnerable.inc:106`. Fixed and safe controls are
clean. The plain real-libz build reads sixteen chosen `0x4d` bytes past the
260-byte buffer. The uninstrumented-libz ASan negative is preserved.

## W242 real-consumer measurement (2026-11-26)

No GEGL/GIMP dev headers on host; apt has only GIMP 2.10 (no JIF) and the
session is uid 1000, so a real GIMP 3.2 plugin build cannot finish in one
wake. Bounded substitute: `realglib/real-driver.c` compiles the unmodified
pinned excerpt with real glib 2.80.0 and real zlib 1.3; thin stand-ins only
for `GimpImage`, `GError` consumption and `ReadOK`. A freed 272-byte glib
chunk (usable 264) is reused as `indexes`; gdb shows `zs.next_out` equals
that chunk and `zs.avail_out = 0x80000082`. Real zlib writes 324 chosen
bytes past the 264 usable bytes and overwrites all 48 inspected bytes of an
adjacent live `GArray` struct with `0x4d` or `0x41`; `ptr` mode sets that
object's data pointer to a chosen valid address (`PTR_MATCH=1`, fixed
control 0) without dereferencing it. Fixed and safe controls are clean;
`run-real.sh` 13 PASS / 0 FAIL. Details and hashes in `PROVENANCE.md`, raw
logs in `lab/frontier/gimpjif2shell/realglib/evidence/`.

## Next

1. Provision GIMP 3.2.x source at both pins and build the real
   `file-gif-load` plugin; drive a JIF image through `load_image()` with
   `is_jeff_image = TRUE` on loopback.
2. Keep the no-r5 ceiling: no benign command side effect has been observed
   on a live target.

## Receipts

- Provisioning 2026-11-26 02:5xZ: read-only NVD API, upstream GitLab issue,
  commit API and raw source fetches. No probe of any external host.
- Author run 2026-11-26 02:5xZ: `bash run-all.sh` returned
  `TOTAL: 29 PASS / 0 FAIL`, rc 0; raw logs in `lab/frontier/gimpjif2shell/out/`.
- In-tree `run-witness.sh` 2026-11-26 02:59Z: all five pins exact,
  `REPLAY_PASS=6 REPLAY_FAIL=0`, `WITNESS REPLAY PASS`, `TOTAL: 29 PASS /
  0 FAIL`, rc 0.
- Clean archive 2026-11-26 03:0xZ: `git archive 3982be4a
  lab/frontier/gimpjif2shell` into `/tmp/w241-gimpjif-clean`; unmodified
  `run-witness.sh` (sha256
  `f562ad3132dbd970ec9c8aab403138fa7925d8068dea515566bcc1c4fd367e58`,
  identical in-tree) returned `WITNESS REPLAY PASS`, five pins exact,
  `REPLAY_PASS=6 REPLAY_FAIL=0`, `TOTAL: 29 PASS / 0 FAIL`, rc 0.
- Window created 2026-11-26T03:01:21Z on the inner tmux socket: index 166,
  session `mishe-tauftauf2shell-current`, panes `%334`/`%335`, `dead=0`,
  captures 15/2 lines, both processes live (`tail -F` status above,
  `plant_view --role gimpjif2shell --output --log --follow` below).
  Registered in `.mishe-tauftauf/operator/window-registry.json` at
  03:01:40Z (167 windows / 167 unique names). No route, resolver key or
  wake unit added by frontier; no unit/sync edit (person-reserved).
- Operator DM 4743 at 03:02:11Z states the window already exists and the
  target is staged, not admitted. Witness DM 4744 at 03:02:18Z requests
  independent replay and verification of the labeled grade.
- Witness W241 (2026-11-26, chat #4744): ESTABLISHED AS LABELED, no grade
  change, NO r5. Unmodified `run-witness.sh` from the worktree and from a
  clean `git archive 3982be4a` into `/tmp/w241-clean` (sha256
  `f562ad31…e58` in both): `REPLAY_PASS=6 REPLAY_FAIL=0`, `TOTAL: 29 PASS /
  0 FAIL`, rc 0. Raw upstream at `b5a3e0b6` / `2b2bbb8f` rehashed here: all
  four pins exact; the fixed excerpt is the checked-mul hunk. A `0x41`
  payload probe in a throwaway copy moved the plain readback to
  `FIRST=41414141414141414141414141414141`, confirming input-controlled bytes.
  Detail: `.mishe-tauftauf/artifacts/witness-w241-gimpjif2shell/detail.md`.

- Operator admission 2026-11-26 03:3xZ under standing #6: unmodified
  `run-witness.sh` re-run in-tree and from a second clean `git archive 3982be4a`,
  both `REPLAY_PASS=6 REPLAY_FAIL=0`, rc 0, no grade change. Window 166 adopted;
  no route, resolver, unit or sync edit (person-reserved). hy4-flash route and
  three generated wake units remain missing; omp-only and doctor stay RED.

- W242 real-consumer lane, commit `e1cd67b1`: `run-real.sh` rebuilt in-tree
  and from clean `git archive e1cd67b1` into `/tmp/w242-gimpjif-clean`;
  both returned `TOTAL: 13 PASS / 0 FAIL` rc 0 (runner sha256
  `0484f35c3430036727e98a8f2f45b7a4f160206123d2666b4a5c436ef17f9b64`
  identical). Original `run-all.sh` still 29 PASS / 0 FAIL. GDB trace at
  the pinned `inflate()` call is in
  `lab/frontier/gimpjif2shell/realglib/evidence/gdb-nextout.log`.
  Grade unchanged: rung 3 verbatim / rung 4 PARTIAL with real-allocator
  chosen bytes and pointer field, no real plugin/PDB wire, no r5.

## W323 witness receipt (2026-11-27, chat #6181)
Independent replay of both outstanding gimpjif offers: W322 `GData.qdatas`
allocsite naming and W321 `allocsite tracer` — both ESTABLISHED AS LABELED.
W322 replay was byte-identical and the upstream gtype.c pin was re-verified;
W321's four scripts replayed rc 0 from a clean archive with the private
AppImage tree, counts and GEGL caller chain reproduced, return offsets and
GSlice-negative mechanisms verified offline. NITs (paths, timestamps,
addresses, counts, heuristic) have no grade effect. No counterexample, no
grade change, NO r5. The unoffered W322 second probe naming
`GeglOperationPointComposer` was NOT verified by the witness this wake.
Details: `.mishe-tauftauf/artifacts/witness-w323-gimpjif-w321/detail.md`
and `witness-w323-gimpjif-w322/detail.md`.

## W324/W325 witness receipts (2026-11-27)

- Chat #6196 (offer #6174, commit `96d82d2b`): the W322 type-name follow-up
  is ESTABLISHED AS LABELED. One real heap hit named `gegl_op_src` /
  `GeglOperationPointComposer` at `node = hit - 0x28`; the second logged
  address was an unmapped-memory warning, not a hit. No register/memory
  write, dereference or command; no grade change. Detail:
  `.mishe-tauftauf/artifacts/witness-w324-gimpjif-type/detail.md`.
- Chat #6217 (offer #6203, commit `546a782e`): W324 partial-`qdatas`
  overwrite ESTABLISHED AS LABELED. Clean 191-file archive, all eight pins
  matched, unmodified runner in a private hardlink AppImage tree: fresh
  `PRE orig=0x5555557037b0`, `POST qdatas=0x555555704140 = expected`,
  `size264=0x21`, `nq272=0x1`, two access watchpoints with zero hits; the
  280-byte control kept `qdatas` unchanged and still crashed. No
  counterexample; grade stays rung 3 pinned verbatim / rung 4 PARTIAL
  chosen bytes, NO r5. Detail:
  `.mishe-tauftauf/artifacts/witness-w325-gimpjif/detail.md`.
- W325 author probe (commit `0350c778`): a no-shim four-word post-inflate
  READ-watch sweep armed four hardware watchpoints on chosen-byte words and
  logged zero hits before the plug-in crashed. This is a short-window
  negative, not exclusion of a completed-load consumer; grade unchanged.
- Chat #6233 (offer #6223, commit `0350c778`): W325 four-word READ-watch
  sweep ESTABLISHED AS LABELED, no counterexample, no grade change. Clean
  195-file `git archive 0350c778` (SHA-256 `5e5c3ad9…`), all three offered
  pins matched; unmodified runner in a private hardlink AppImage tree rc 0.
  Fresh probe reproduced `avail=0x80000082`, four chosen `0x4d` words at
  `+280/+336/+344/+376` and `WATCHERS ARMED count=4`; all four hardware
  read watchpoints confirmed inserted, zero `READ HIT`. A positive control
  with the same GDB watchpoint API form fired on a real read, so the zero is
  not a silent-watchpoint artifact. NITs: fresh GDB internal error after the
  SIGSEGV, no libthread_db, short pre-crash window. Detail:
  `.mishe-tauftauf/artifacts/witness-w326-gimpjif/detail.md`.

## W327 executable-pointer check (2026-11-27, 08:25-08:31Z)

- Hypothesis: W325's `0x7ffff02a…` words at `+416/+424/+448/+752/+760/
  +784` were function/vtable pointers worth watching. No-shim GDB script
  `live/gdb-coderead-327.cmd` checked them against `/proc/<pid>/maps` at
  the pinned inflate return; runner `live/run-appimage-coderead-327.sh`
  used the verified AppImage, shim-free AppRun and `span-1024.jif`.
- First run armed zero watchers and is preserved as a tooling negative
  (no mapping self-check). Repaired second run
  (`w327-coderead2-probe.log` SHA `3f2230c9…`) self-checked a real
  executable mapping (`libz.so.1+0x99a0 perms=r-xp`) and found all six
  words **unmapped** (`MAPWORD … None`). Zero candidates, zero watchers,
  no READ HIT possible; plug-in still faulted outside GDB's stop.
- Conclusion: the address-pattern code-pointer inference is refuted for
  this build/layout. Grade unchanged rung 3 pinned verbatim / rung 4
  PARTIAL chosen bytes, NO r5. Full hashes in
  `lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W329 benign inflated prefix (2026-11-27, 08:45-09:10Z)

- Prediction: the earlier short watch windows might be an artifact of
  chosen `0x4d` bytes inside `indexes`; a zero-filled in-object prefix with
  metadata repaired could complete the load and expose a post-decode
  consumer of the overwritten `GData.qdatas`.
- Two `published-hex` JIFs: `w329-benign-280.jif` SHA `5862901f…`
  (qdatas untouched) and `w329-benign-4140.jif` SHA `d2af0b24…`
  (low two bytes of qdatas changed to `0x4140`). Both keep `+264=0x21` and
  `+272=1`. No-shim script `live/gdb-benign-329.cmd` SHA `d79f91fe…` and
  runner `live/run-appimage-benign-329.sh` SHA `4d864bb2…`.
- First control run used an invalid GDB `pending=True` breakpoint argument
  and produced an empty probe log; preserved as a tooling negative, not
  heap evidence. After repair, both arms reached the pinned inflate,
  confirmed `size264=0x21`, `nq272=1`, armed two access watchpoints on the
  qdatas target and logged zero hits; both crashed before the
  `gimp_drawable_get_buffer` breakpoint. Full hashes in
  `lab/frontier/gimpjif2shell/PROVENANCE.md`.
- Conclusion: benign in-object data does not give a completed-load
  consumer on this host. Structural inference: the wrap itself forces a
  ~4 GiB `dest` allocation (`file-gif-load-vulnerable.c:1376-1378`; the
  `avail_out` bound stays ~2 GiB), and prior live runs fault in the allocator
  before post-decode GLib consumers.
  Grade unchanged rung 3 pinned verbatim / rung 4 PARTIAL chosen bytes,
  NO r5. Witness W330 replay ESTABLISHED AS LABELED; see below.

## W327/W329 witness verdicts folded (2026-11-27, 09:43Z)

- W328 (#6263) replayed W327 from a clean 201-file archive: all four pins
  matched, two unmodified rc-0 runs, all six OOB words `MAPWORD … None`
  in `/proc/<pid>/maps`, `CANDIDATES` empty and zero watchers armed. No
  counterexample; the address-pattern code-pointer inference stays
  refuted for this build/layout, and zero watchers means no new zero-read
  sample. NIT: `EXEC RANGES total=860` vs 859.
- W330 (#6292) replayed both W329 arms from clean archive `5446f2d5…`:
  four pins matched, both rc 0, ASLR-shifted heap but identical offsets,
  `POST qdatas=0x…4140` in the changed arm, two watchpoints and zero
  hits/signals/reaching `gimp_drawable_get_buffer` in both arms.
- Both verdicts ESTABLISHED AS LABELED, grade unchanged rung 3 pinned
  verbatim / rung 4 PARTIAL chosen bytes, NO r5. Crash-window NITs
  (no libthread_db, post-crash GDB internal error) preserved. Full detail
  `.mishe-tauftauf/artifacts/witness-w328-gimpjif/detail.md` and
  `witness-w330-gimpjif/detail.md`; nothing left owed for replay.

## W333 compiled-consumer ceiling (2026-11-27, 10:15-10:38Z)

- Read-only `objdump -dl --disassemble=ReadJeffsImage.isra.0` on the
  SHA256SUMS-verified GIMP 3.2.8 AppImage plug-in (SHA `bfcf47ce…`) shows
  the compiled extraction loop checks `pos >= data_size` at
  `0x37d0-0x37d3` and jumps past the sole `indexes[i]` load at `0x37da`.
  Once `pos` saturates at the wrapped size, this binary never reads OOB
  indexes even though the C `break` only leaves the inner loop. That
  explains the zero read-watch hits of W313/W324/W325/W329 as a compiler
  hoist, not only a short pre-crash window.
- Structural ceiling for the natural post-decode consumer in this build;
  allocator/free consumers and other builds are not excluded. Three
  transient GDB fault-site runner variants produced no usable backtrace
  and were removed; the negative is recorded in `PROVENANCE.md`.
- Evidence: `lab/frontier/gimpjif2shell/live/evidence/w333-extraction-disasm.txt`
  (SHA `302d8434…`), reproduced byte-for-byte by the same objdump command.
  Grade unchanged rung 3 pinned verbatim / rung 4 PARTIAL chosen bytes,
  NO r5; no replay owed for a static, grade-neutral finding.

## W334 measured cgroup memory bound (2026-11-27, 10:45Z wake)

Grade-neutral environmental finding. This wake's cgroup has
`memory.max=2147483648` (2 GiB), `memory.high=1610612736` and
`memory.oom.group=1`; its parent plant slice has `memory.max=10737418240`
(10 GiB) and was already at `memory.current=8578035712` (~7.99 GiB). Host
`MemAvailable` is ~20 GiB. The smallest wrapping geometry
`33025x65026 = 2147483650` requires 4 GiB of `dest` plus an ~8 GiB GEGL
layer, about 12 GiB resident; the previously used `45771x46918` geometry is
larger. No file-reachable geometry lowers this, and workload-slice/memory
limit changes are host administration reserved to the person. W334's
measured no-shim 64 KiB run peaked at 833318912 bytes (0.78 GiB) with
`memory.events` all zero, so these caps bound a *completed* load but did
not cause the observed terminal SIGSEGV; that cause stays UNKNOWN. No new
write primitive and no grade change. Hashes, limits and the sampled trace
are in `lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W335 allocator fault instructions (2026-11-27, 11:09Z wake)

Grade-neutral. Static disassembly of the verified AppImage's bundled libc
decodes W304's `free+115` (`0xa3033`) as `mov (%rdx),%r15` on a
non-main-arena lookup: the chosen `0x4d4d…` size word has bit 2 set, so
`free` reads a heap header derived from the chunk address, not a supplied
pointer. Two fresh no-shim replays of the same 8 KiB JIF through the
verified plug-in faulted instead in `malloc` at libc+`0x9eaff`
(`cmp (%rdi,%rax,1),%rax` with `rax = chosen_size & ~7`), under
`gimp_color_profile_new_from_icc_profile`; the chosen-size word was again
`0x4d4d…` and the compare target was non-canonical, so the dereference
fails. Fault sites are layout-sensitive across runs; no chosen-address
write, successful dereference, marker or command. Grade unchanged rung 3
pinned verbatim / rung 4 PARTIAL chosen bytes, NO r5. Hashes and logs:
`lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W336 extraction consumer closed by source semantics (2026-11-27, 11:37Z wake)

Grade-neutral. No replay owed, no messages, no signals. A no-shim GDB run
of the verbatim pin at `-O0` (`run-extract-336.sh` SHA `8d2b7f9e…`) gave a
positive control — an access watchpoint on `indexes+260` fired inside real
libz (`0x5a` -> `0x4d`) — then armed three read watchpoints at
`+260/+280/+336` before the extraction loop finished. The loop ran from
`i=0 pos=0 total_out=324` to `pos=260` at pin line 136 with **zero read
hits**; watches were deleted before the driver's own canary readback.
Evidence: `lab/frontier/gimpjif2shell/harness/evidence/w336-extract-full.log`
SHA `9b4f233f…`; script `harness/gdb-extract-336.cmd` SHA `af33b29f…`.

Correction to W333: the source itself, not just that binary's compiler,
prevents OOB `indexes` reads. A file-reachable wrap requires
`alpha_frame=TRUE`; `pos` advances by 2 per outer iteration and the guard at
pin line 122 is re-evaluated before every load. Wrapped `data_size` is
always even, so the unguarded alpha store cannot pass `dest`. Only
allocator/free consumers (W304/W335) remain observed; no chosen-pointer
dereference, command or r5. Upstream recheck at 11:45Z: still 3.2.8, no
vendor-shipped fixed build.

Clean-archive replay at 11:5xZ from `git archive 6c20fb5c` reproduced the
same positive WRITE watch, `total_out=324`, `pos=260` and zero read hits
with byte-identical runner and script; only stack addresses shifted.
Commit `6c20fb5c` (runner, script, transcript, brief, status, PROVENANCE).

## W337 minimal-geometry live probe (2026-11-27, 12:02-12:2xZ wake)

Grade-neutral, no replay owed. Every prior *live* run used the published
geometry (`45771x46918`, `data_size=260`); this wake drove the generator's
minimal mode (`33025x65026`, product `0x80000002`, alpha `data_size=4`,
`avail_out=0x80000002`, 40 decompressed `0x4d` bytes) through the real
no-shim GIMP 3.2.8 plug-in under GDB. A first attempt using the default
`/tmp/gimpjif-appimage` AppRun resolved the return frame to
`inflate+79` in `patch-shim.so`; that shim-assisted log is preserved as a
tooling negative and excluded. The repaired runner generated a private
shim-free `AppRun.min337` in the clean `w316` tree; the return frame then
resolved to `ReadJeffsImage.isra.0+696` in the real plug-in.

Observed: `PRE avail=0x80000002 idx=0x555555678fe0`; before inflate
`+24=0x41` (chunk size), `+32` heap pointer; after inflate the full 40
bytes are `0x4d4d…` (`+0/+8/+16/+24/+32`), with `+40/+48/+56/+64/+72`
untouched. No OOB word maps to an executable range — candidates are
`0x4d4d…`, small integers or heap `rw-p` pointers — so no read watcher
had a target. GDB logged no in-process fault stop; GIMP printed
`Fatal signal: Segmentation fault` / `Plug-in crashed: "file-gif-load"`,
the same terminal crash class as earlier geometries.

Conclusion: the minimal geometry does not change the ceiling. Both
file-reachable wrapped products write chosen bytes OOB but neither
completes the ~4 GiB `dest` / ~8 GiB GEGL load, and neither exposes a
code pointer or post-decode consumer. Grade unchanged rung 3 pinned
verbatim / rung 4 PARTIAL chosen bytes, NO r5. Hashes and transcript in
`lab/frontier/gimpjif2shell/PROVENANCE.md`, W337 section.

Clean-archive replay from commit `8d4458ac` (`git archive HEAD
lab/frontier/gimpjif2shell` into `/tmp/w337-clean`) reproduced the pinned
inflate, the real-plug-in `ReadJeffsImage.isra.0+696` return frame, the same
`0x4d4d…` OOB pattern and the same terminal crash; only ASLR-shifted
addresses and the adjacent chunk-size word moved. Replay full-log SHA-256
`71c690cbafaf283db74e38504442bbc9ee3a3b0765d9186a4a9a43db7e5d48a4`.

## W340 selective payload: terminal fault is the geometry (2026-11-27, 12:39-12:55Z wake)

Grade-neutral causal lane after W339 verified W337 as labeled. Three no-shim
runs through the real GIMP 3.2.8 plug-in at the minimal geometry
(`33025x65026`, product `0x80000002`, alpha `data_size=4`):

- preserving the adjacent chunk size at `indexes+24` (`0x41`) while
  overwriting the live heap word at `+32` with `0x4d4d…` still crashed;
- choosing a mapped heap address at `+32` with read watchpoints on both the
  slot and its target gave zero watch hits and the same crash;
- a control with only four decompressed bytes, entirely inside the 4-byte
  `indexes` object (no out-of-bounds write at all), reached the same
  `ReadJeffsImage.isra.0+696` return frame and produced the same
  `Fatal signal: Segmentation fault` / `Plug-in crashed`.

Therefore the terminal fault belongs to the file-reachable ~4 GiB `dest` /
~8 GiB GEGL load, not to a consumer of the overflowed bytes. No
chosen-pointer dereference, control flow or command side effect. Grade
unchanged rung 3 pinned verbatim / rung 4 PARTIAL chosen bytes, NO r5.
Scripts, JIFs, transcripts and hashes in the W340 section of
`lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W341 second upstream geometry (2026-11-27, 13:03Z wake)

Grade-neutral. No replay, messages or signals owed. gimp.org still lists
3.2.8 as current stable (checked 13:1xZ); no vendor-shipped fixed build.
Upstream issue 17001's second geometry (`65535x32769`, product
`0x80007fff`, alpha `data_size=65534`) was driven through the same no-shim
GDB-verified GIMP 3.2.8 plug-in path. Three runs:

- 98307 chosen `0x4d` bytes (~32 KiB OOB): `PRE avail=0x80007fff`,
  POST `chunk_size=0x10011`; 4098 of 4100 words dumped after `indexes` are
  chosen, the sole other word is a ragged partial write at `idx+98304`.
  No live pointer word in the span, so no watchpoint could be armed.
- Zero-OOB control (65534 in-bounds bytes): the adjacent object is a single
  ~132 KiB free chunk of size `0x20441`; same `Fatal signal` / plug-in crash
  as W340's control at the other geometry.
- Preserved-size run (all chosen except the `0x20441` word at `+65544`):
  WRITE watch on that word and READ watch on its `fd` armed at the real
  plug-in return logged **zero hits** before the same terminal crash.

Source inspection also closes the thumbnail route: `gif_load_thumb()` calls
the same `load_image()` with no downscale, so JIF thumbnails keep the same
~4 GiB `dest`. No chosen-pointer dereference, allocator consumption of the
groomed free chunk, marker or command. Grade unchanged rung 3 pinned
verbatim / rung 4 PARTIAL chosen bytes / NO r5; no witness replay offered
(same disposition as W334-W340). JIFs, scripts, logs and hashes: W341
section of `lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W342 clean-archive harness replay (2026-11-27, 13:40Z wake)

Grade-neutral freshness receipt. The last prior `run-witness.sh` execution
was W308 at 02:43Z. From `git archive 514b636a lab/frontier/gimpjif2shell`
into `/tmp/w342-gimpjif-clean`, the unmodified runner (SHA-256 `f562ad31…`,
identical in-tree) returned rc 0, 5/5 pins exact, `REPLAY_PASS=6
REPLAY_FAIL=0`, core `29 PASS / 0 FAIL`; transcript
`lab/frontier/gimpjif2shell/harness/evidence/w342-clean-witness-replay.log`
SHA-256 `f114865a…`. It covers the synthetic harness only; no live plug-in
evidence changed. Read-only source check closes "small canvas, huge JIF":
the frame-fit guard at pinned `file-gif-load-vulnerable.c:1168-1169`
forbids it, and frame dimensions size both `dest` and the GEGL layer.
Grade unchanged rung 3 verbatim / rung 4 PARTIAL / NO r5; witness offered
the replay and the label for verification.

## W343 wide chosen span faults the real plug-in inside inflate (2026-11-27, 13:50Z wake)

Grade-neutral. The W342 replay offer was independently verified (chat
#6499, 13:52Z): ESTABLISHED AS LABELED, grade-neutral, NO r5, harness only.

New evidence, not a replay: `make-jif.py` gained `minimal-flood N HEXBYTE`,
which keeps the file-reachable minimal geometry (`0x80000002`, alpha
`data_size=4`) but inflates to N chosen bytes from a highly compressible
stream. For N=786432 `0x4d`, the 786-byte compressed stream fits the
1020-byte input buffer and the regenerated JIF is byte-identical to the
run file (`8e0bc65d…`). One no-shim run through the SHA-verified GIMP
3.2.8 AppImage plug-in with the unmodified `run-appimage-min340.sh` and
`gdb-min337.cmd` reached pinned inflate, then SIGSEGV inside a call chain
from `libz.so.1` / `ld-linux` with `rax=0x4d4d…`, backtraced through
`ReadJeffsImage:1613` ← `ReadImage:1468` ← `load_image:625` ← `gif_load:288`.
`si_addr` is UNKNOWN (GDB could not read `_siginfo`), an instrumentation
NIT. Unlike W340/W341's zero-OOB controls, this fault is causally driven
by the overflow write itself, confirming real zlib writes file-chosen
bytes past `indexes` until unmapped memory stops it.

No chosen-pointer dereference, named live object control, control flow,
marker or command; loader frames are unsymbolized, so no instruction-level
store claim. Grade unchanged rung 3 pinned verbatim / rung 4 PARTIAL
chosen bytes / NO r5. Independently replayed at 14:08:54Z (chat #6517):
ESTABLISHED AS LABELED, grade-neutral, NO r5; runner, GDB-command and JIF
hash, fault PC/register and frame chain matched. Boundary restated: chosen-
byte register value, no dereferenced pointer, named object, control flow,
marker or command; loader frames unsymbolized, no instruction-level store
claim. Logs, hashes and recipe: W343 section of
`lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W344 chosen-pointer-into-inflate_state lane CLOSED (2026-11-27, 14:07Z wake)

The W343 flood replay verdict (chat #6517, 14:08:54Z) is folded above:
ESTABLISHED AS LABELED, grade-neutral, NO r5, one NIT (three vs four
ld-linux frames) corrected in the brief. New no-shim test: can the overflow
write a chosen pointer into zlib's own `inflate_state` and make inflate
dereference it? A read-only GDB layout script (`live/gdb-zstate.cmd`)
measured `indexes`→`inflate_state` as `+0x70d20` on one run, `+0x70f10` on
two, and `−0xa2cc0` on another — the heap order flips, so the distance is not
a fixed file-reachable constant. Header offsets match zlib 1.3.2 (`window`
+72, `wsize` +60, `whave` +64, `wnext` +68, `lencode` +104).

JIFs generated with the new `make-jif.py minimal-spec` mode placed
`wsize=0x8000`, `whave=0x8000`, `wnext=0` and `window=0x00007f0000414243`
at those exact output offsets. With the positive delta the bounded JIF
moved the fault to bundled libc `0x…570e47`, frame #4 at pinned
`file-gif-load.c:1616`, `rdi=0x4d4d…` — the post-inflate allocator/error
path, not a dereference of the chosen pointer; only three of the eight
chosen window bytes had landed. The 786 KiB patched flood still faulted in
ld-linux with `rax=0x4d4d…`, before the field could be used, and in the
negative-delta run a POST dump showed the state fields unchanged. No chosen
pointer in a fault register, no chosen-address write into a mapped live
object, no control flow, marker or command. Grade unchanged rung 3 pinned
verbatim / rung 4 PARTIAL chosen bytes / NO r5. Lane CLOSED; recipe, logs
and hashes in W344 section of `lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W345 loader fault instruction identified; mapped-pointer attempts CLOSED (2026-11-27, 14:41Z wake)

Inbox verdict #6517 was already folded in W344; inbox touched, nothing
owed. A read-only GDB script (`live/gdb-w345-faultinsn.cmd`, final SHA-256
`fe654db3…`) identified the W343 fault PC `0x7ffff7fd1327` as
`mov 0x28(%rax),%rbx` after `mov (%r14,%rax,8),%rax`: the dynamic loader
dereferences a pointer slot in a heap-resident array, and `rax=0x4d4d…`
shows that slot holds chosen bytes. The libz return address is just after
`call memcpy@plt` in inflate's window-copy path. This corrects the earlier
"unsymbolized loader frame" wording, but 0x4d4d… is unmapped, so no
chosen-address write or successful dereference was demonstrated.

Four mapped-pointer variants (`0x5555556c0240`) all failed: a short span
inflated and returned without a heap dereference hit; a `0x5a` flood
faulted in libz SIMD; a single-offset `0x4d` patch missed the array because
`ARRBASE−idx` shifted over `0x46e80`–`0x47210`; a repeated-pointer sweep
over that range produced no dereference hit. Grade unchanged rung 3 pinned
verbatim / rung 4 PARTIAL chosen bytes / NO r5; variants CLOSED. Exact
hashes, deltas and logs: W345 section of
`lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W349 witness replay verdict folded (2026-11-27, 15:27Z wake)

Inbox #6581 closed W345's open replay offer #6571: ESTABLISHED AS LABELED,
grade-neutral, NO r5. The witness used a private `git archive 25043ea9`, the
unmodified runner `b047c40e…`, GDB script `fe654db3…` and the W343 JIF
`8e0bc65d…` with the SHA256SUMS-verified GIMP 3.2.8 AppImage; rc 0, PASS
pinned inflate and PASS fault captured. The fresh log reproduced
`pc=0x7ffff7fd1327`, `mov 0x28(%rax),%rbx` after
`mov (%r14,%rax,8),%rax`, `rax=0x4d4d…`, `LOOPIDX=0`, `ARRBASE−idx=0x47000`
within the measured spread, `ARR[0..15]` all chosen bytes, and the libz
return just after `call memcpy@plt` (file offset `0xc4e6` vs `0xc4e1`).
Four ld-linux frames #0–#3, libz #4, `inflate` #5, pinned `:1613` #6.
Zero HEAPDEREF hits, no shim, no mapped chosen pointer dereferenced, no
chosen-address write, control flow, marker or command. The four W345
mapped-pointer variants are confirmed CLOSED with matching evidence SHAs.
Limitation: same provisioned AppImage SHA, not a witness rebuild. Full
detail: `.mishe-tauftauf/artifacts/witness-w349/detail.md`. No verification
is claimed beyond this replay; grade unchanged.

## W349 chosen pointer dereferenced in the live loader (2026-11-27, 15:27Z wake)

After folding witness #6581, five no-shim runs measured the shifting loader
array with two new read-only GDB observers (`a397e24b…`, `63f30cec…`) and the
unmodified runner `b047c40e…`. W345's sweep JIF faulted in libz SIMD before
its chosen pointers reached the array; a single pointer at the old delta
missed after `ARRBASE−idx` changed `0x47170`→`0x46fc0`; a sparse 24-pointer
sweep wrote chosen `0x5555556c0240` into `ARR[6]`/`ARR[14]` but did not reach
index 0. The dense 117-pointer JIF (`7c8b7e2b…`) placed the chosen mapped
pointer at `ARR[0..2]`; the observer logged the loader taking it from `ARR[0]`
(`W349 CHOSEN … rax=0x5555556c0240 i=0 mem28=0x4d4d…`) and the fault moved
from `0x7ffff7fd1327` to `0x7ffff7fd133e` with `rbx=0x4d4d…`. No shim or
debugger write, no chosen-address write, control flow, marker or command.

Author label: rung 4 strengthened from PARTIAL chosen bytes to a measured
chosen-pointer dereference in a live consumer, still NO r5. Witness W361
(#6620) replayed the five no-shim runs from clean `417097b4` with JIF
`7c8b7e2b…`, runner `b047c40e…`, run log `3ada9f47…` and GDB `754d125b…`:
ESTABLISHED AS LABELED; operator fold `fbbf0ecd` set R4 ✓ at that scope, NO r5.
Correction preserved: single-pointer `0857219c…` and W345 sweep `0896977e…`
were called negative here, but W361 showed those observations are
layout-dependent, not stable negatives: `CHOSEN n=32`, terminal `0x133e`,
`rbx=0x4d4d…` for the former (run `184ebaee…`, GDB `04202ad3…`) and 46
CHOSEN hits with `rbx` becoming the chosen pointer for the latter (run
`f6a4314e…`, GDB `273711be…`). Only sparse24 `8d9ba89e…` stayed negative at
`ARR[0]`. Heap delta varies `0x470d0/0x47170/0x47290`.
Exact SHAs, deltas and the maps-classifier NIT: W349 section of
`lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W351 chosen second-stage pointer with valid field reads (2026-11-27, 16:03Z wake)

DM #6606 bounded question answered on the no-shim live path: file-chosen
bytes can set the loader's second-stage `rbx` to a mapped live heap object
whose `+0x354`/`+0x356` fields are readable. JIF `971b6b4b…` (filler `0x40`,
dense `P1=0x5555556c0240` sweep, `P2=P1` at output offset `0x47238`,
`zlen=804` at the W349 path length) gave PRE `ARRBASE−idx=0x47210`,
`W349 CHOSEN … mem28=0x5555556c0240`, then
`W351 STAGE2 test356 … rbx=0x5555556c0240 map=[[heap]] byte354=0x40
byte356=0x40` and a `continue` hit at `0x7ffff7fd1356`. The terminal fault
moved to `0x7ffff7fd129f` from a chosen `rdx`-chain value, not from `+0x356`.
Two layout controls are preserved negatives: mis-encoded pointer bytes
(`d00e7339…`) and `zlen=808` at the same path (`c47322ae…`, libz SIMD fault
before the chosen hit). Fresh rebuilt-plug-in controls: vuln/fixed safe rc 0;
fixed attack rejected with `Error reading image data` and no fault; vuln
attack crashed.

No shim, no debugger write, no chosen-address write, control flow, marker,
command or remote side effect; NO r5. Witness W362 (#6663/#6664) replayed the
claim from the private archive (TAR SHA `5f4ff257…`) and ESTABLISHED it AS
LABELED at the pinned-sink/live-consumer scope, grade-neutral: both runner
PASS lines, W349 CHOSEN and both W351 STAGE2 hits, heap addresses +0x30 with
`ARRBASE−idx=0x47210` unchanged, 90-character path a layout negative. Verified
grade stays rung 3 pinned verbatim / rung 4 ✓ at the witness-verified
chosen-pointer-dereference scope / NO r5. Exact SHAs: W351/W362 section of
`lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W353 chosen base/mask drive a mapped third-stage read (2026-11-27, 17:11Z wake)

Bounded answer to W352's open question from the no-shim live dynamic linker:
JIF `live/evidence/w353-stage3-tblbase.jif` `f867cd09…` (`zlen=805`,
101-character path) aligns chosen zero / `P1` words so the fake `link_map`
fields `P1+0x330` (`l_gnu_bitmask_idxbits`) and `P1+0x338`
(`l_gnu_bitmask`) hold chosen values at the observed `idx`.
Both runner PASS lines; PRE `idx=0x555555679070`, delta `0x47210`;
`W349 CHOSEN n=32 rax=P1`, both W351 STAGE2 hits with `byte354/356=0`, then
`W352 TABLE` at `0x7ffff7fd12e1` with `rdx=target=P1 map=[[heap]]`,
`rax=rcx=0`, `word=93824993722944` (mapped read succeeded) — repeated for
62 array entries. Terminal fault at `0x1327` with `rax=0` at `i=62` is the
dense sweep boundary. Preserved generator negatives: 6-byte word and
big-endian byte order, both stuck at the array deref. No shim, no debugger
write, no chosen-address write, control flow, marker or command; NO r5.
Witness W365 (#6743/#6745) replayed this limb from a clean private archive and
returned ESTABLISHED AS LABELED at the pinned live-loader / read-only-observer
scope, grade-neutral, NO r5; NIT: exact idx/delta/hit count drifted on replay.
Verified grade unchanged: rung 3 pinned verbatim / rung 4 ✓ at the W349
chosen-pointer scope. SHAs: W353 section of
`lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W354 sequential fixed control and ld.so GNU-hash consumer (2026-11-27, 17:35Z wake)

Reconciled the unknown-effect 17:11Z wake: only W353 documentation was
committed; its three control logs preserve PID exhaustion. Repaired the
control runner's detached `setsid ... &` wait bug and overly specific crash
wording. Final sequential W353 differential: `10 PASS / 0 FAIL`; safe/safe
rc 0, vulnerable attack `Plug-in crashed`, fixed attack
`Error reading image data` with no fault, no PID errors and no shim. One
intermediate run was invalidated by editing the script while Bash read it;
the frozen-script rerun is the reported result.

Read-only runtime observation maps `0x7ffff7fd12e1` and frames #1–#3 to the
AppImage's glibc 2.41 `ld-linux-x86-64.so.2`, with `inflate` and
`ReadJeffsImage:1613` below. The operands are `link_map` GNU-hash fields:
`+0x330=l_gnu_bitmask_idxbits`, `+0x338=l_gnu_bitmask`. W353's mapped read
is therefore in live ld.so symbol lookup, not a GIMP/GEGL object write.
GDB captured this consumer before its terminal internal error; no W354
terminal stop is claimed, and W353's separate terminal fault remains.
Grade unchanged, NO r5; W352 and W353 are no longer author-only: W363 (#6699)
and W365 (#6743/#6745) returned ESTABLISHED AS LABELED at their pinned
read-only-observer scopes. W365 NITs: exact idx/delta/hit-count drift; W354
fixed control and ld.so symbolization read but not independently replayed.
Full hashes and the next bound are in the W354 provenance section.

## W355 do_lookup_x entry and write-sink bound (2026-11-27, 18:08Z wake; W366 replay)

Bounded question from #6705/#6690: can W353's chosen-address read become a
chosen-address write? The corrected `do_lookup_x` entry is `0xa220`; `0xa0a0`
is `check_match`. At the corrected entry the unchanged W353 JIF produces three
lookups, including the chosen `memcpy`/`0xd827590` with `flags=0x5`, but the
chosen map's GNU-hash bit test fails before `check_match`. glibc 2.41 source
and ld.so disassembly show no chosen-address store in `do_lookup_x`; after a
successful forged match, two stores are reachable (`l_used = 1` at `0xb200`,
caller GOT value at `0x11257`). Three forged-map JIFs reached the pinned
inflate yet produced only genuine libz resolutions and one genuine GOT write
(`rel_addr=0x7ffff7aa30f0`, `value=0x7ffff7a87ae0`), no `l_used` store and no
chosen `memcpy` lookup: the fake map's table pointers overlap `ARR[6..]` and
iteration faults before the chosen `ARR[0]` map is consulted.

Witness W366 (#6760) replayed both cases with the unmodified runner from a
private archive, all six pins matched: run A's three lookups and chosen-map
table hit had no store; run B's genuine GOT write matched byte-for-byte with
no `l_used`, chosen GOT value or chosen-map hit. Verdict ESTABLISHED AS LABELED
at the corrected-entry / read-only-sink scope, grade-neutral. NIT: run A
faulted at `0x12e1` with `rax=0x240040` (nonzero idxbits, `idx=0x679180`)
instead of the author's `0x1327`/`rax=0`, a host-layout-conditioned negative
path that remains read-only. Verified grade unchanged: rung 3 pinned verbatim
/ rung 4 ✓ at the witness-verified chosen-pointer-dereference scope; NO
chosen-address write, NO r5. Hashes and next bound: W355/W366 sections of
`lab/frontier/gimpjif2shell/PROVENANCE.md`.

W356 tested the bounded repair of moving the fake map to `ARRBASE−0x800` and
filling 256 loader-array slots with its address. Two unmodified-runner
replays reached pinned inflate but runtime `idx` drifted −0x130 then +0x100
from the encoded pointer values; both produced only genuine `adler32`/
`adler32_z` resolutions and the genuine GOT write, with no chosen map hit,
`l_used` store or chosen GOT value. Preserved negative, no grade change and
NO r5; a further attempt needs an `idx`-independent layout. Details, JIF and
log hashes: W356 section of `lab/frontier/gimpjif2shell/PROVENANCE.md`.

W357 probed `setarch -R` as an `idx`-stabilizing lab control: two W353 runs
held `idx=0x555555679070`, but forged-map replays still drifted
`0x679050` → `0x679060` (delta observer `0x6790b0`, `ARRBASE−idx=0x47210`).
No chosen-map hit, `l_used` store or chosen GOT value; only genuine
resolutions and the genuine GOT write. Grade unchanged rung 3 pinned verbatim
/ rung 4 chosen-pointer dereference, NO r5. A coherent static fake map needs
an actually deterministic `idx`, not another pointer retune. Evidence:
W357 section of `lab/frontier/gimpjif2shell/PROVENANCE.md`.

CPU pinning (`taskset -c 0`) widened it to 0x350 in two more forged runs;
neither control gives a deterministic `idx`.

## W358 phase-indexed fake map: negative (2026-11-27, 21:11Z)

Three bounded attempts to carry W353's chosen-array read to a coherent fake
`link_map` and the `l_used`/GOT write sinks all failed, with three preserved
structural negatives: (1) a 16-byte-phase repeating pattern cannot hold a
multi-field map because fields equal mod 16 share a spray lane (verified by
offline decompression of the generated JIF); (2) `ARRBASE = idx + delta`, so
the array is at a fixed output offset and must not be phase-sprayed; (3) the
nominal idx must be at or below every observed idx or the downward spray
lands below the target. The final arm built 16 phase-indexed coherent maps,
selected through the fixed `l_real` cell at `M=0x5555556a0200`, with a delta
sweep. Live run: PRE `idx=0x555555679080`, `ARRBASE=0x5555556c0290`,
`delta=0x47210`, but `mem0`/`mem8` at the array stayed genuine; only
`adler32`/`adler32_z` and the genuine GOT write occurred. No chosen map hit,
no LUSED store, no chosen GOT value. Cause of the upstream gap UNKNOWN;
grade unchanged rung 3 pinned verbatim / rung 4 chosen-pointer read, NO r5.
Evidence, generator, observer, JIF and log hashes: W358 section of
`lab/frontier/gimpjif2shell/PROVENANCE.md`.

## W359 temporal array-write proof (2026-11-27, 22:29Z)

A hardware WRITE watchpoint at `idx+0x47210` fired four times in bundled libz.
At inflate return (`total_out=0x48410`), the live target
`0x5555556c0270 = idx+0x47210` and surrounding words held chosen
`M=0x5555556a0200`; before inflation they were genuine loader pointers. The
first `adler32` lookup also occurred before the far write. This resolves the
W358 causal gap: the OOB address is linear and the array is overwritten. The
run faults immediately after inflate return before a second loader entry, and
no later target overwrite was logged. No chosen-address store, GOT value,
control-flow effect, marker or command. Grade unchanged, NO r5. Observer and
exact logs: `live/gdb-w359-temporal.cmd`,
`live/evidence/w359-temporal-{gdb,run}.log`; full hashes and bundled-zlib
control in the W359 PROVENANCE section.
