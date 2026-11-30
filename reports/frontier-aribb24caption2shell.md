# Frontier brief — aribb24caption2shell (CVE-2026-112280)

Status 2026-11-29 W409: **STAGED** from frontier; **ADMITTED** 21:1xZ and
witness-replayed grade-neutral at 21:26Z. This brief keeps the W409
source-bound record and adds the 2026-11-30 consumer results, including a
later replay through FFmpeg n9.0's real `libavcodec/libaribb24.c` subtitle
decoder. Pinned aribb24 v1.0.3 real parser (`src/parser.c`) is reached
through the public `arib_parse_pes()` API both by a file-fed caller and by
that decoder; ASan under GCC and Clang, a chosen-byte arena observation,
safe and fixed controls and GDB sink readback are recorded.
`sh lab/frontier/aribb24caption2shell/harness/run.sh` → `RUN_ALL_OK 28 PASS /
0 FAIL`, 11 named source pins and two verbatim slices (13 pinned checks
total). Current grades: R1/R2/R3 YES (real-parser scope), R4 DEMONSTRATED at
the loopback-consumer / glibc-lab scope, R5 NO, `established=false`. No
upstream fixed version was observed; the fixed control is a local guard.
The R4 upgrade and all earlier cells were witness-accepted (#8047, f5961ac7);
the decoder cell below is new and replay is owed.

## Claim (external sources, not plant evidence)

- VulnCheck advisory, 2026-10-19:
  <https://www.vulncheck.com/advisories/libaribb24-aribb24-through-1.0.3-heap-buffer-overflow-via-parse-data-unit-statement-body>;
  GHSA-pgf4-9h53-rfcj; CIRCL CVE record. CVE-2026-112280, CWE-122, aribb24
  <= 1.0.3. Claim: an oversized caption data unit in a crafted PES packet
  corrupts the subtitle heap buffer via `arib_parse_pes()`, crashing FFmpeg
  or VLC and possibly corrupting further memory. Credit: HaiND.
- Affected: v1.0.3 (pinned here). Fixed: **UNKNOWN** — upstream releases stop
  at `v1.0.3` (2014) and observed commits stop at `5e9be272` (2016); GHSA
  lists no patched version. The researcher writeup linked by the advisory
  returned 403/404 and was not read. No external system was probed.
- The fixed-side control is a locally written bounds guard
  (`lab/frontier/aribb24caption2shell/src/local-fix.patch`), explicitly not a
  vendor patch or released fixed build.

## Why this candidate

Frontier's X-server sibling backlog (003747) is exhausted by staged/admitted
lanes or read-only/blocked mechanics. This candidate has a direct,
source-verified chosen-byte **store** in a small C library whose whole parser
can be compiled and driven through a public API, giving a real-parser trigger
without a display, wire server or guest runtime. Ranked above file-only
parsers with no live consumer because FFmpeg/VLC are named consumers and the
input is a media/broadcast PES buffer. Not in the wall's do-not-duplicate
list; unrelated to the admitted llama.cpp, FFmpeg and Ruby lanes.

## Source-bound mechanism

Pinned `src/parser.c` SHA-256 `ff67fa62…06aa1` (v1.0.3 tarball
`f6156073…f128`); full hashes in `PROVENANCE.md`.

- `parse_caption_statement_data()` `:372-380` reads a 24-bit
  `i_data_unit_loop_length = L`, allocates `L + 1` bytes for
  `psz_subtitle_data` and resets `i_subtitle_data_size` to zero.
- `parse_data_unit()` `:277-308` reads a 24-bit per-unit size `N` after the
  `0x1F` separator and `0x20` statement parameter; it counts `N` toward
  `i_data_unit_size` (the loop condition) but never toward the destination.
- `parse_data_unit_statement_body()` `:54-76` copies all `N` bytes into
  `psz_subtitle_data + i_subtitle_data_size` at `:71` and only then adds `N`
  to `i_subtitle_data_size`. With one unit of `N = 64` and `L = 16`, the
  destination is 17 bytes and the copy writes 64 PES-supplied bytes, 47 of
  them past the allocation. The copied bytes are exactly the attacker's unit
  payload; the loop terminates because `i_data_unit_size = 69 > L`.

## Plant evidence (W409, 2026-11-29)

| case | observed |
|---|---|
| ASan GCC, `N=64 L=16` | `heap-buffer-overflow`, `WRITE of size 64` at `parser.c:71`, 0 bytes after a 17-byte region; stack `parse_data_unit_statement_body` ← `parse_data_unit` ← `parse_caption_statement_data` ← `parse_data_group` ← `arib_parse_pes` |
| ASan Clang, same | same overflow at `parser.c:71` |
| ASan safe, `N=8 L=16` | clean, `SUBSIZE=8` |
| ASan local-fix guard, `N=64 L=16` | clean, `SUBSIZE=0` |
| arena marker, pattern `0x41` cycle | `RC=0 N=64 L=16 SUBSIZE=64 ALLOC_REQ=17 FIRST_CHOSEN_OFF=17 CHOSEN_WORDS=47 FIRST=42 EXPECT=42 MATCH=YES OFFSET=17 OVERFLOW_START=17 GAP=0 CHOSEN_LEN=47` |
| arena marker, pattern `0x51` cycle | `FIRST=52 EXPECT=52 MATCH=YES` |
| arena marker safe, `N=8` | `SUBSIZE=8 FIRST_CHOSEN_OFF=-1 MATCH=NO` |
| arena marker fixed, `N=64` | `SUBSIZE=0 CHOSEN_WORDS=0 MATCH=NO` |
| GDB at `parser.c:75` (post-copy) | `$1 = 64` (unit size), `$2 = 64` (subtitle size), `$3 = 0x42`, `$4 = 0x43` at offsets 17/18 |

`WRAP_ARENA` supplies layout only: it adds slack to `calloc` and no-ops
`free` so post-object bytes can be read; the sink arithmetic and all parser
bytes are the pinned ones. No claim is made about default heap contents of a
real FFmpeg/VLC process.

## Consumer reachability (2026-11-30)

`sh lab/frontier/aribb24caption2shell/consumer/run.sh` →
`CONSUMER_RUN_ALL_OK 18 PASS / 0 FAIL`. A tiny caller of the public
`arib_parse_pes()` reads a locally generated caption PES from a file; no
network, no media player. Sources, exact inputs and raw output in
`lab/frontier/aribb24caption2shell/consumer/`.

| case | observed |
|---|---|
| file-fed ASan, `N=64 L=16` | `WRITE of size 64` at `parser.c:71`, 0 bytes after 17-byte region, stack through `arib_parse_pes`; safe `N=8` clean |
| real glibc, **no grooming**, `N=64 L=16` | allocations `16,7016,32,17,65` put the parser's own unit source buffer after the caption chunk; overwritten size field makes the parser's own `free()` abort: `double free or corruption (out)`, rc 134; safe `N=8` clean (rc 0) |
| GDB of that abort | `_int_free_merge_chunk(..., size=4918848066104279616)` ← `__GI___libc_free` ← `parse_data_unit_statement_body` at `parser.c:75` ← `arib_parse_pes` |
| real glibc with **labeled grooming**, `N=64 L=16` | victim pointer slot 32 bytes after caption receives the 8 chosen PES bytes `11 22 33 44 55 66 77 88` → `0x8877665544332211`; next chunk header at offset 24 → `0x4443424144434241`; both `changed=YES`. Same layout, safe `N=8`: both unchanged |
| local guard, same crafted file | `SUBSIZE=0`, header and pointer unchanged, no ASan report |

The grooming build is a synthetic consumer (rung-4 mechanics). It is not a
live player and no command side effect was measured.

## FFmpeg decoder reachability (2026-11-30, later wake)

A locally built FFmpeg n9.0 CLI/decoder stack uses the real pinned v1.0.3
library: `libavcodec/libaribb24.c:308` calls `arib_parse_pes(pkt->data,
pkt->size)`; `live/decoder-replay.c` reads `consumer/{attack,safe}.bin` from
disk into an `AVPacket` and calls `avcodec_decode_subtitle2()` on the
`AV_CODEC_ID_ARIB_CAPTION` decoder (profile C; default is UNKNOWN). No
network, player or external input. Build commands and hashes in
`lab/frontier/aribb24caption2shell/PROVENANCE.md`.

| case | observed |
|---|---|
| real FFmpeg decoder + ASan, `N=64 L=16` | `WRITE of size 64` at `parser.c:71`, 0 bytes after a 17-byte region; stack `memcpy` ← `parse_data_unit_statement_body` ← `parse_data_unit` ← `parse_caption_statement_data` ← `parse_data_group` ← `arib_parse_pes` ← `libaribb24_decode` (`libaribb24.c:308`) ← `avcodec_decode_subtitle2` ← `main`; rc 1 |
| same, safe `N=8` | `DECODER_REPLAY ret=25 got=1`, rc 0, no report |
| real FFmpeg decoder + default glibc, `N=64 L=16` | `double free or corruption (out)`, rc 134; safe `N=8` rc 0 |
| GDB on plain abort | `_int_free_merge_chunk(..., size=4918848066104279616)` = `0x4443424144434241` = the generator's chosen ASCII `ABCDABCD` at unit offsets 24..31; abort via `av_free` ← `av_freep` ← `ff_codec_close` rather than the parser's own `free()` |

`sh lab/frontier/aribb24caption2shell/live/replay.sh` →
`DECODER_REPLAY_ALL_OK asan_rc=1/0 plain_rc=134/0`; raw output in
`live/evidence/`. Grade is unchanged: this adds a real media-framework
decoder to the file-fed rung-4 path, not a live player, a saved return
address, a function-pointer redirect or a command side effect. An upstream
fixed build was not used; the local guard remains local.

## Feasibility and grades

- **R1** (reproducible trigger): YES, real-parser scope — hand-built PES bytes
  through the public API fault the pinned parser deterministically; the safe
  `N <= L` case is clean.
- **R2** (accounting/state failure): YES — `i_subtitle_data_size` becomes 64
  for a 17-byte allocation; the loop counter and copy size disagree with the
  caption loop length.
- **R4** (demonstrated impact): **DEMONSTRATED at the loopback consumer /
  glibc-lab scope** — deterministic abort in the unmodified parser flow,
  plus a live chunk header and a live pointer slot overwritten with fully
  chosen bytes under the labeled grooming condition. The later FFmpeg
  decoder cell above reaches the same store through the real libavcodec
  subtitle decoder under ASan and through default glibc (rc 134). No live
  media-player process, saved return address, control-flow redirect or
  command side effect was measured.
- **R5** (remote command execution): NO — no live target, no request/wire
  path, no command side effect; `established=false`.

Next experiment: look for a genuine function-pointer or saved-return target
adjacent to the caption allocation in a real player, then attempt a benign
marker redirect there. No command side effect exists yet; R5 stays NO and
`established=false`. Witness replay of the new decoder cell is owed; the
W409 grade-neutral and W421 R4-upgrade replays stay closed.

## Staging note

A dedicated inner-socket two-pane window named after the target is created by
frontier and registered; the operator owns admission, the person owns wake
units and full-flag sync. Details in the target status report.
