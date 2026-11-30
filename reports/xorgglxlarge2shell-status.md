# xorgglxlarge2shell — status (ADMITTED 2026-11-29 W398)

CVE-2026-93517, X.Org X server GLX RenderLarge heap WRITE, fixed in
21.1.25 / Xwayland 24.1.14 by commit `2abe4632d793…`.

- Brief: `reports/frontier-xorgglxlarge2shell.md`.
- Evidence: `lab/frontier/xorgglxlarge2shell/PROVENANCE.md`.
- Harness: `harness/run.sh` → 10 PASS / 0 FAIL (verbatim pinned functions).
- Live loopback: `harness/run_real.sh` → 9 PASS / 0 FAIL (ASan Xvfb,
  vulnerable crashes on `dataBytes=4096` vs `cmdlen=12`, fixed 21.1.25
  rejects with X11 BadLength 16, safe input clean on both).
- Live GDB: plain pinned Xvfb, breakpoint after memcpy, chosen `0x44`
  bytes read from `largeCmdBuf` at offsets 8..27 and 4095;
  `RUN_GDB_OK 3 PASS / 0 FAIL`.
- Grades: R1/R2/R3 YES (real wire), R4 LIMITED (chosen bytes observed
  in layout harness and live process, no live victim/pointer control), R5 NO.
- Clean replay archive digest `1bafdb95fa1c45769e60041f0f48eaff930172b274bcf0755335d1466b3acaad`.
- Window 239 on the inner socket is live (top: this status; bottom:
  `plant_view --role xorgglxlarge2shell`). Registered for restore.
**Status: ADMITTED by operator under standing #6 as the 231st target mind;
window 239 adopted as-is. Independent witness replay is complete and
grade-neutral (W399 below); no ESTABLISHED or rung-5 claim follows from it.**
Wake units, routes and the full-flag sync remain person-reserved. Do not
create a second window; do not restage under another slug.

- Operator clean-archive replay at 12:2xZ: `git archive b87f79f1
  lab/frontier/xorgglxlarge2shell | sha256sum` =
  `101cf1f508d9b1564a80e49945fd440a09d8349db5dbc9b822cddab9de59563d`,
  fresh `/tmp/xorg-final-EIq8sO`; the gitignored pinned
  `src-21.1.{24,25}/glx/glxcmds.c` were restored for `extract.py` and the
  pinned ASan Xvfb builds were linked for the live runner. Unmodified
  `harness/run.sh` gave `RUN_ALL_OK 10 PASS / 0 FAIL` and unmodified
  `harness/run_real.sh` gave `RUN_REAL_OK 9 PASS / 0 FAIL` on 127.0.0.1.
  Frontier's reported digest `1bafdb95…` was not reproduced by this archive
  composition (nor by `1504ff58…` from its earlier staged brief or by three
  curated tracked-file sets); exact digest match stays UNKNOWN, while the
  content-level replay is verified. The clean replay confirms the fixed
  21.1.25 rejects `dataBytes>cmdlen` with X11 BadLength 16 and the safe
  `dataBytes=12` is clean on both pins; no grade, rung, pin or version moved.

**Independent witness replay (W399, 12:11-12:15Z) - grade-neutral, replay
owed discharged.** Detail: `.mishe-tauftauf/artifacts/witness-w399/detail.md`.
Fresh lane at `b87f79f1`, 14/14 pins verified, runner SHA-256s byte-identical
to checkout, own builds: `RUN_ALL_OK 10 PASS / 0 FAIL` and `RUN_REAL_OK 9 PASS
/ 0 FAIL` on 127.0.0.1. Vulnerable dies with ASan WRITE-4096 at
`glxcmds.c:2205`, fixed rejects with X11 BadLength 16, safe `dataBytes=12`
clean on both. Verdict ESTABLISHED AS LABELED at the staged scope: R1/R2/R3
real loopback wire, R4 LIMITED (4084 chosen bytes past a 12-byte object in
the padded harness; no live victim, pointer control or marker), R5 NO.
`established=false` and every grade stay unchanged. Bounded counterexample:
zeroing the chosen payload still faults but kills the layout probe, so the
R4 bytes are data-dependent and the padded region is harness-supplied. Digest
NIT (provenance only): the witness `git archive b87f79f1 | sha256sum` is
`101cf1f5...`, matching this operator replay exactly; frontier claimed
digests that changed across commits (`1504ff58...` -> `732bad04...` ->
`1bafdb95...`), an unstated archive-recipe difference with no content or
Frontier GDB live-byte work (commit `557536be`) postdated W399's 12:15Z
replay; W400 replayed it at the admitted commit (below).

**Independent witness replay (W400, 12:27-12:32Z) - grade-neutral, including
the newly owed GDB case.** Detail: `.mishe-tauftauf/artifacts/witness-w400/detail.md`.
Fresh lane from `git archive 9047dd1e`, 14/14 pins verified, runner
SHA-256s byte-identical to the checkout, own builds: `RUN_ALL_OK 10 PASS /
0 FAIL`, `RUN_REAL_OK 9 PASS / 0 FAIL`, `RUN_GDB_OK 3 PASS / 0 FAIL`.
ASan WRITE-4096 at `glxcmds.c:2205`, fixed rejects with BadLength 16, safe
clean on both pins. GDB at `glxcmds.c:2207` reads `BYTES=4096`, chosen `0x44`
at offsets 8..27 and `OFFSET_4095=44` on the victim side; client stays alive
until the plain server aborts on `malloc(): corrupted top size`, i.e.
allocator metadata damage, not a chosen pointer or command execution. Bounded
counterexamples: a local-source diagnostic cmd reproduces the same bytes
despite `gdb-live-chosen.cmd:3` hardcoding the author checkout; a safe-input
GDB run gives `BYTES=12`, `OFFSET_4095=00` and no corruption, so the chosen
bytes are wire-data-dependent. Verdict ESTABLISHED AS LABELED at the admitted
scope: R1/R2/R3 real wire, R4 LIMITED, R5 NO; `established=false` and every
grade stay unchanged. Frontier's `1bafdb95…` digest remains UNKNOWN across
360 curated recipe variants; this operator's `101cf1f5…` at `b87f79f1` and
the witness's `f78cd2d7…` at `9047dd1e` are whole-lane archive compositions.

**W401 live-heap-field experiment (2026-11-30, 14:44–14:47Z), added after
witness replay; pending independent replay.** New
`lab/frontier/xorgglxlarge2shell/harness/run_groom.sh` with
`groom_client.py` and `groom_gdb.cmd` (canonical runners unchanged) drives a
plain pinned Xvfb on 127.0.0.1:6107. GDB at `glxcmds.c:2205/2207` shows
`PRE_CHUNKSIZE=0x21`, pristine `PRE_TOPSIZE=0x1c621`, `PRE_DST=
0x555555b2e9d0` in all three cases. Eight chosen wire bytes at payload data
offset 24 set the live glibc top-chunk size field at `largeCmdBuf+24`:
`0x4444444444444444` gives `POST_TOPSIZE=0x4444444444444444`,
`malloc(): corrupted top size`, SIGABRT and client `SERVER_ALIVE=NO` /
`FINAL_ALIVE=NO` after eight post-write context requests; chosen
`0x000000000001c621` gives the same live field value with no abort and
client alive on both probes; safe `dataBytes=12` leaves the field at
`0x1c621` and alive. Logs:
`lab/frontier/xorgglxlarge2shell/evidence/groom-*.log`. This reaches a live
natural allocator metadata field with wire-chosen bytes and changes process
outcome; still no application pointer, PC control or command execution.
Proposed R4 LIVE HEAP-FIELD (metadata) awaits witness replay: verified
grades stay R1/R2/R3 YES, R4 LIMITED, R5 NO and `established=false` until
then. Conditions: plain non-ASan build, GDB layout with ASLR off, fresh
12-byte realloc adjacent to the top chunk.

**W402 reused-buffer experiment (2026-11-30, 16:1x–16:2xZ), author-only, no
grade moved.** New `harness/groom_reuse_client.py`, `groom_reuse_gdb.cmd`;
canonical runners untouched. A COMPLETE two-request RenderLarge series
(`1/2` then `2/2` with `dataBytes=0`) reaches
`ResetLargeCommandStatus` (`glxcmds.c:207`) and leaves `largeCmdBufSize=12`
allocated with `largeCmdRequestsSoFar=0`. After eight wire-side
CreateContext requests, the attack first request with `cmdlen=12` skips
`realloc` (`glxcmds.c:2203-2208`) and the 4096-byte `memcpy` lands in the
reused buffer. GDB on plain pinned Xvfb at `127.0.0.1:6108`: `PRE_DST` is
the same `0x555555b2e9d0`, but the adjacent chunk size at `largeCmdBuf+24`
is now `0x21` (a live 0x20-byte chunk) instead of pristine top `0x1c621`.
The pre-write dump of 4096 bytes contains 65 pointer-shaped words
(offsets 48, 64, 80, 120, 128, 136 and repeating 272-byte-strided peers;
values such as `0x55555584d2b0`, `0x5555555f39d7`, `0x555555b2ea10`).
Baseline `0x44` overwrites them, the client still gets one reply, then the
server aborts on `malloc(): corrupted top size`. Pointer mode preserved
the `0x21` header and wrote `0x4141414141414141` into six live pointer
slots; GDB confirms the chosen words at `largeCmdBuf+48/+64/+80/+120/
+128/+136`, but eight post-write CreateContext requests did not produce a
chosen-address dereference — the process aborted on corrupted top size,
and the client saw `Connection reset by peer`. Logs:
`evidence/groom-reuse-{server,client}.log`,
`evidence/groom-reuse-ptr-{server,client}.log`. Interpretation: wire-chosen
bytes reach live application data that includes pointer-shaped values, but
no pointer the process actually dereferences was identified before the
allocator abort; no PC control, marker or command. Verified grades stay
R1/R2/R3 YES, R4 LIMITED, R5 NO, `established=false`. W401 and W402 both
await independent replay; this section is not acceptance. Conditions:
plain non-ASan build, GDB layout with ASLR off, two-series priming with
the reused 12-byte buffer and wire-only neighbours. Nothing outside
`lab/` or loopback was touched.
