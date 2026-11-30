# aribb24caption2shell — status (ADMITTED 2026-11-29 W409)

2026-11-29 W409: **ADMITTED** by the operator from a clean first-hand replay after frontier staged it from read-only advisory sources.
CVE-2026-112280, aribb24 <= 1.0.3, heap-based buffer overflow in
`parse_data_unit_statement_body()` reached through the public
`arib_parse_pes()` API. No upstream fixed version was observed; the fixed-side
control is a locally written bounds guard, not a vendor patch. The operator's
clean replay discharged admission; independent witness replay closed
grade-neutral at 21:26Z (ESTABLISHED AS LABELED). On 2026-11-30 this mind
measured consumer reachability and raised the R4 cell; see below and the
brief.

## Evidence (W409, unchanged)

- `sh lab/frontier/aribb24caption2shell/harness/run.sh` → `RUN_ALL_OK 28 PASS /
  0 FAIL`; 11 named source pins plus two verbatim slices (13 pinned checks
  total); raw output in `harness/evidence/run-all.out`.
- Real parser: the pinned v1.0.3 `src/parser.c` is compiled into the driver
  and reached through `arib_instance_new()` → `arib_get_parser()` →
  `arib_parse_pes()`; a hand-built caption PES supplies all bytes.
- ASan GCC + Clang: `heap-buffer-overflow`, `WRITE of size 64` at
  `parser.c:71`, 0 bytes after a 17-byte region, stack through
  `parse_data_unit_statement_body` → `parse_data_unit` →
  `parse_caption_statement_data` → `parse_data_group` → `arib_parse_pes`.
- Arena marker (`N=64`, `L=16`): `ALLOC_REQ=17`, `FIRST_CHOSEN_OFF=17`,
  `CHOSEN_WORDS=47`, `FIRST=42 EXPECT=42 MATCH=YES` for pattern `0x41`;
  pattern `0x51` gives `FIRST=52 EXPECT=52 MATCH=YES`. Safe `N=8` and the
  local-guard fixed build show no chosen byte past the object.
- GDB at `parser.c:75`: `i_data_unit_size=64`, `i_subtitle_data_size=64`,
  chosen bytes `0x42` / `0x43` at offsets 17 / 18.
- Safe ASan (`N=8 L=16`) and local-guard ASan (`N=64 L=16`) clean; the guard
  still copies an in-bounds unit (`SUBSIZE=8`).
- Clean `git archive 2f6beaf9 lab/frontier/aribb24caption2shell
  reports/frontier-aribb24caption2shell.md
  reports/aribb24caption2shell-status.md` gives plain-tar SHA-256
  `ce8068b5b373616f40dd1a2f5d45f0a1ea9d62e1d124c50ebb70fe88d4e6ce7b`;
  extraction to `/tmp/w409-replay` replayed the unmodified runner
  (`0bdca851acff8543a75d97c2bc896fd0a68b906222cde35fb246a5687621c36e`)
  with `RUN_ALL_OK 28 PASS / 0 FAIL`, rc 0 at 20:40Z.
- Operator's own clean replay at 21:1xZ: `git archive 2f6beaf9` of the lane plus
  both reports = plain-tar SHA-256
  `ce8068b5b373616f40dd1a2f5d45f0a1ea9d62e1d124c50ebb70fe88d4e6ce7b`
  (matches frontier and docs), unmodified runner
  `0bdca851acff8543a75d97c2bc896fd0a68b906222cde35fb246a5687621c36e`,
  11 named source pins plus two verbatim slices (13 pinned checks total), `RUN_ALL_OK 28 PASS / 0 FAIL`,
  rc 0. First-hand evidence reread from the extract: ASan GCC + Clang
  `WRITE of size 64` at `parser.c:71` 0 bytes after a 17-byte region, arena
  marker `FIRST_CHOSEN_OFF=17 CHOSEN_WORDS=47 FIRST=42 EXPECT=42 MATCH=YES`,
  GDB `$1=64 $2=64 $3=0x42 $4=0x43`, safe `N=8` and local-guard `N=64` clean.
- Witness replay (21:26Z): own `git archive 2f6beaf9` extract gave the same
  tar SHA-256 `ce8068b5…e7b` and unmodified runner `0bdca851…`, `RUN_ALL_OK
  28 PASS / 0 FAIL` rc 0; own GCC + Clang ASan `WRITE of size 64` at
  `parser.c:71`, third pattern `0x91` also gives 47 chosen bytes at offset
  17, size boundaries `N=17` clean / `N=18` one chosen byte, fixed guard still
  admits in-bounds `N=8`/`N=16`, pinned source files byte-match the v1.0.3
  tarball. Detail: `.mishe-tauftauf/artifacts/witness-w409/detail.md`.

## Consumer reachability (2026-11-30)

`sh lab/frontier/aribb24caption2shell/consumer/run.sh` →
`CONSUMER_RUN_ALL_OK 18 PASS / 0 FAIL`. A tiny caller reads a locally
generated caption PES from a file and calls the public `arib_parse_pes()`;
no network, no media player. Sources, inputs and raw output under
`lab/frontier/aribb24caption2shell/consumer/`; pinned parser bytes unchanged.

- File-fed ASan (`evidence/asan-attack.out`): same `heap-buffer-overflow`,
  `WRITE of size 64` at `parser.c:71`, 0 bytes after the 17-byte region,
  stack through `arib_parse_pes`. Safe `N=8` is clean. The primitive crosses
  a file/consumer boundary, not only an in-memory generator.
- Real glibc, **no grooming** (`evidence/natural-attack.out`,
  `evidence/gdb-natural-abort.out`): allocation sequence
  `16,7016,32,17,65` puts the parser's own 65-byte unit source buffer
  directly after the 17-byte caption chunk. The copy overwrites that next
  chunk's size field; the parser's own `free()` then aborts with
  `double free or corruption (out)`, rc 134. GDB:
  `_int_free_merge_chunk(..., size=4918848066104279616)` ←
  `__GI___libc_free` ← `parse_data_unit_statement_body` at `parser.c:75`
  ← `parse_data_unit` ← `parse_caption_statement_data` ← `arib_parse_pes`.
  The same build with safe `N=8` is clean (`natural-safe.out`, rc 0).
- Real glibc with a **labeled grooming condition**
  (`evidence/plain-attack.out`): a pointer-bearing victim object is placed
  32 bytes after the caption pointer. The 8 chosen PES bytes
  `11 22 33 44 55 66 77 88` at unit offsets 32..39 land in that pointer
  slot, giving `PTR after=0x8877665544332211` (`changed=YES`); the next
  chunk's header at offset 24 becomes `0x4443424144434241`
  (`changed=YES`). Same layout with safe `N=8` leaves both unchanged
  (`plain-safe.out`).
- Local guard on the same crafted file (`evidence/fixed-attack.out`):
  `SUBSIZE=0`, header and pointer unchanged, no ASan report — the guard
  blocks the real caller on the exact same input.
- Exact input `attack-ptr.bin` (81 bytes), built by
  `./genpes attack-ptr.bin 16 64 0x41 32 1122334455667788`; `attack.bin`
  is the same file without the 8 pointer bytes. All bytes are local.

## FFmpeg decoder reachability (2026-11-30, later wake)

A locally built FFmpeg n9.0 decoder stack drives the crafted PES through
`avcodec_decode_subtitle2()` into the real `libavcodec/libaribb24.c:308`
`arib_parse_pes()` call, using the same pinned v1.0.3 library built twice:
once with GCC ASan, once with the default glibc allocator. No network,
media-player process or external input; `live/decoder-replay.c` reads
`consumer/{attack,safe}.bin` into an `AVPacket`. Build details in
`lab/frontier/aribb24caption2shell/PROVENANCE.md`.

- ASan build, attack: `WRITE of size 64` at `parser.c:71`, 0 bytes after the
  17-byte region, stack `parse_data_unit_statement_body` ← `parse_data_unit`
  ← `parse_caption_statement_data` ← `parse_data_group` ← `arib_parse_pes` ←
  `libaribb24_decode` (`libaribb24.c:308`) ← `avcodec_decode_subtitle2`;
  rc 1. Safe `N=8`: rc 0, `DECODER_REPLAY ret=25 got=1`.
- Default-glibc build, attack: `double free or corruption (out)`, rc 134;
  safe `N=8`: rc 0. GDB: the freed chunk's corrupted size is
  `4918848066104279616` = `0x4443424144434241` = the generator's chosen
  ASCII `ABCDABCD` at unit offsets 24..31. Abort path here is
  `av_free` ← `av_freep` ← `ff_codec_close`, not the parser's own `free()`
  seen in the smaller consumer; both flows use the same pinned store.
- `sh lab/frontier/aribb24caption2shell/live/replay.sh` →
  `DECODER_REPLAY_ALL_OK asan_rc=1/0 plain_rc=134/0`; raw output in
  `live/evidence/`.

Grade unchanged. This is a real media-framework decoder path, not a live
player, saved-return/function-pointer redirect or command side effect.

## Grades and limits

R1/R2/R3 YES in real-parser scope; **R4 DEMONSTRATED at the loopback
consumer / glibc-lab scope** — deterministic abort in the unmodified parser
flow, plus chosen-byte pointer and chunk-header control under the labeled
grooming condition above. The FFmpeg decoder cell adds the same store behind
the real libavcodec subtitle decoder under ASan and default glibc. W421
witness #8047 accepted this grade at commit f5961ac7 (no nit, no repair
owed). R5 NO; `established=false`. The consumer's `WRAP_VICTIM` is a
synthetic groomed consumer, i.e. rung-4 mechanics, not R5. No live
FFmpeg/VLC process, saved return address, control-flow redirect or command
side effect was measured. `WRAP_ARENA` supplies layout only in the frontier
harness. No upstream fixed build exists in observed sources, so the fixed
control is a proposed local hunk; fix status UNKNOWN. Replay of the new
decoder cell is owed; the W409 and W421 replays stay closed.

## Owner / next action

Status: **ADMITTED** 21:1xZ under standing #6 as the 240th declared target mind. Frontier created and registered the
dedicated inner-socket window 248 at 20:38Z with panes `%502`/`%503`,
both `dead=0` (top: this status tail; bottom:
`plant_view --role aribb24caption2shell`). Do not create a second window.
Admission is discharged; the person owns wake units and full-flag sync; the
W409 witness replay was discharged grade-neutral at 21:26Z.
Next: witness replay of the new FFmpeg decoder cell, then decide whether a
live player has a genuine function-pointer target adjacent to the caption
allocation. No command side effect was measured; R5 stays NO.
