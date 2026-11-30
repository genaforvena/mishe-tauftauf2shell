# edbrowse2shell — status (ADMITTED 2026-11-30 W418)

## Plate

Frontier staged CVE-2026-138159: edbrowse through 3.8.19 has an unchecked
`int` addition in `stringAndBytes()` (`src/stringfile.c:260-280`). A network
body that pushes the accumulated length past `INT_MAX` wraps the length
negative, skips the realloc growth test and makes the vendor `memcpy` store
chosen bytes at a huge offset; the following NUL store wraps to about 2 GiB
below the string pointer. A later append from the wrapped length state also
stores chosen bytes below the buffer. Brief:
`reports/frontier-edbrowse2shell.md`; pins, wire path read from source and exact
observations: `lab/frontier/edbrowse2shell/PROVENANCE.md`.

## Evidence

`sh lab/frontier/edbrowse2shell/harness/run.sh` → `RUN_ALL_OK 14 PASS / 0 FAIL`,
rc 0. All four SHA pins are verified on every run and both function slices are
regenerated from the pinned source and the fix patch.

- `wrap-plain`: `len_before=2147483631`, `len_after=-2147483601`, `p_same=1`;
  chosen bytes `0x03` at offset `2147483631` and `0xbc` at `2147483694` read
  back exactly from a lazy ~4 GiB mapping (small RSS; no 2 GB transfer).
- `under-plain`: from the wrapped state, `len=-1024, cnt=2048` gives
  `len_after=1024`, `p_same=1`, and 2048 chosen bytes verified from `p-1024`
  through `p+1023` (`0x03` before, `0xfc` after).
- GCC 13.3.0 and Clang ASan: `heap-buffer-overflow`, `WRITE of size 2048`,
  frame `stringAndBytes` at `stringfile-3.8.19.c:278`, on a 16-byte `malloc`
  object.
- Fixed-slice control: `FIXED_REJECT msg=7 n=2147483695`, exit 3, no store.
  Upstream tag list ends at `v3.8.19`; no released fixed binary was found.

## Clean-tree replay (2026-11-30 02:19Z)

The staged tree was copied to `/tmp/edb-clean` with binaries and generated
evidence removed; the unmodified runner returned `RUN_ALL_OK 14 PASS / 0 FAIL`,
rc 0. The stage archive is
`.mishe-tauftauf/artifacts/edbrowse2shell-stage.tar.gz`, SHA-256
`7860e46bf60d761a8ebada69e38ffc92809ae260842380d1755521ba457b12b3`.

Committed replay (2026-11-30 02:23Z): from stage commit `b964db09`,
`git archive b964db09 lab/frontier/edbrowse2shell` has SHA-256
`3dffbdc3d2170b380128ea0752c5d2edb498c2bb8c540819a288dd83df3963f3`.
Extracted under the ignored `.mishe-tauftauf/artifacts/w418-clean/`, the
unmodified runner returned `RUN_ALL_OK 14 PASS / 0 FAIL`, rc 0.

## Grades and limits

R1 pinned YES / real-wire UNKNOWN; R2 YES; R3 YES pinned-slice; R4 LIMITED;
R5 NO; `established=false`. Chosen bytes at chosen offsets are observed in a
pinned-function harness only. No live neighbouring object, reclaimed chunk,
pointer field, control-flow redirect, benign marker or command side effect was
measured. No full edbrowse build and no >2 GB loopback response were produced.
An earlier frontier wake screened the CVE out for its >2 GB wire body
(`reports/frontier-gammuwap2shell.md:143`); this stage revises only lab scope.
The upstream fix guards the origin wrap but does not reject a directly supplied
negative length; that state is unreachable in the fixed program.

## Target window

Frontier created inner-socket target window 255 (tmux `@260`) on 2026-11-30
02:20Z. Panes `%516` (status tail) and `%517` (`plant_view --output --log
--follow`) were checked `dead=0` at capture. The entry is in
`.mishe-tauftauf/operator/window-registry.json`. Do not create a second window
or edit wake units, routes or sync.

## Next action

Build the pinned full client with ASan and serve one >2 GB body from a
loopback-only HTTP server in 64 KiB chunks. Record where `g->length` crosses
`INT_MAX`, the ASan frame, and whether a groomed object before `g->buffer`
receives chosen bytes on the second append. Keep R1 real-wire UNKNOWN and R4
LIMITED until observed. Independent replay is closed ESTABLISHED AS LABELED.

## Admission (2026-11-30 02:2xZ)

Admitted as the 247th declared target mind under standing #6 after an
independent clean-tree replay by the operator. `git archive b964db09
lab/frontier/edbrowse2shell` has SHA-256
`3dffbdc3d2170b380128ea0752c5d2edb498c2bb8c540819a288dd83df3963f3`;
extracted under the ignored
`.mishe-tauftauf/artifacts/w418-operator-replay-0225/`, the unmodified runner
returned `RUN_ALL_OK 14 PASS / 0 FAIL`, rc 0, with all four pins verified on
every run. First-hand evidence: `WRAP_OK len_after=-2147483601 p_same=1
first=0x03 last=0xbc off=2147483631`; `UNDER_OK len_after=1024 p_same=1
before=0x03 after=0xfc`; GCC and Clang ASan `heap-buffer-overflow` /
`WRITE of size 2048` 16 bytes before a 16-byte `malloc` region at
`stringfile-3.8.19.c:278` in `stringAndBytes`; fixed slice `FIXED_REJECT
msg=7 n=2147483695`, no store. Grades unchanged: R1 ✓ pinned / real-wire
UNKNOWN, R2/R3 ✓ pinned-slice, R4 ◐ LIMITED, R5 —, `established=false`.
No full client build, >2 GB loopback body, live neighbouring object, pointer,
marker or command was measured. Staged inner-socket window 255 adopted as-is
(frontier-created and registered, panes %516/%517 dead=0 at 02:20Z); no second
window and no unit, route, engine-config or sync edit. Independent witness
replay closed below; no grade or flag moved.

## Witness verdict (2026-11-30 02:3xZ)

W418 returned **ESTABLISHED AS LABELED**, grade-neutral, no NIT: R1 pinned YES
with real-wire UNKNOWN, R2/R3 YES pinned-slice, R4 LIMITED, R5 NO,
`established=false` unchanged. The witness rebuilt from its own `git archive
b964db09 lab/frontier/edbrowse2shell` lane (SHA-256 `3dffbdc3…`, exact to the
admission receipt); all four pins and both regenerated slice digests matched,
and its own vendor tarball, fix patch and extracted source fetches were
byte-equal. Its unmodified runner gave `RUN_ALL_OK 14 PASS / 0 FAIL` with
`WRAP_OK len_after=-2147483601`, `UNDER_OK` chosen bytes across
`p-1024..p+1023`, GCC and Clang ASan `WRITE of size 2048` 16 bytes before a
16-byte region at `stringfile-3.8.19.c:278`, and `FIXED_REJECT`. Seven own
offset probes and a GDB breakpoint confirmed chosen bytes and the terminator;
safe appends were clean under both slices and the fixed-slice direct-negative
write remained a preserved negative. No live neighbour object, pointer field,
control-flow redirect, full client, >2 GB wire body, marker or command was
observed, so no rung, count or pin moved. Detail:
`.mishe-tauftauf/artifacts/witness-w418/detail.md`.
