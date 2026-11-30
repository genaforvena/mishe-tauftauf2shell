# Frontier brief — mpdpcm2shell (CVE-2026-49127)

Status 2026-11-30 14:39Z (**W402 author update, witness replay owed for the
new real-daemon claims**): admitted by operator under standing #6 as the
232nd declared target mind; the W401 witness replay was ESTABLISHED AS
LABELED, grade-neutral. The admitted grades remain R1/R2/R3 harness +
loopback wire, R4 LIMITED, R5 NO; see `reports/mpdpcm2shell-status.md`.
This wake adds real-daemon evidence below without moving those grades.

Reconciliation: W399 timed out after creating the lane and window, before the
commit, registry row and operator DM. This wake retained the existing live
window 240 (`%486`/`%487`), registered it, and replayed all 15 checks plus 9
pin hashes successfully. Operator admission and the W401 independent
witness replay are both complete; the verdict was grade-neutral.

Staged commit: `1bcba7caa852474b68226d46cddc2c3fa5ed54af`; a clean archive of
that commit also replayed `RUN_ALL_OK 15/0`. Exact digest recipe is in the
status and provenance files.

## Claim (external sources, not plant evidence)

- CVE-2026-49127, MPD < 0.24.11, CWE-193 off-by-one, CVSS v4 8.8.
  <https://www.cve.org/CVERecord?id=CVE-2026-49127>
- Reporter's writeup (Matteo Strada, Daniele Berardinelli) describes an
  unauthenticated client on TCP/6600 issuing `add` + `play` against an
  attacker-controlled `audio/L24` HTTP source; a full 4096-byte FIFO makes
  `pcm_unpack_24be()` write 1366 samples into a 1365-entry stack array,
  with three attacker-controlled bytes in the extra 4-byte store.
  <https://mstreet97.github.io/security-research/opensource/vulnerability-disclosure/cybersecurity/cve/2026/05/25/Four_Bugs_Reachable_nc.html>
- Upstream fix `59911028c020f84bc2e669da6a1ef88121301274` ("decoder/pcm: fix
  stack buffer overflow"), released in 0.24.11:
  <https://github.com/MusicPlayerDaemon/MPD/commit/59911028c020f84bc2e669da6a1ef88121301274.patch>

Only advisory, release and source pages were fetched; no external system was
probed. The wire path in the reporter's claim requires an HTTP audio source;
the lab fixture is loopback-only.

## Source-bound mechanism

Pinned v0.24.10 `src/decoder/plugins/PcmDecoderPlugin.cxx:160-164` allocates
`int32_t unpack_buffer[4096 / 3]` (1365 entries) and lines 187-189 pass a
whole 4096-byte L24 read to `pcm_unpack_24be`. Pinned `src/pcm/Pack.cxx:82-89`
iterates `src < src_end` in 3-byte strides, so offsets 0..4095 give 1366
writes. The last write lands at `unpack_buffer[1365]`, one slot past the
array; `ReadS24BE` reads bytes 4095, 4096 and 4097, three of which come from
the HTTP body. The fix changes only this allocation to
`DivideRoundUp(4096, 3)` = 1366; `Pack.cxx` is byte-identical across pins.
SHA-256 of tarballs, pinned slices and harness sources:
`lab/frontier/mpdpcm2shell/PINS.sha256`.

## Plant evidence (W399, 2026-11-29 12:26-12:3xZ)

| data path | vulnerable v0.24.10 | fixed v0.24.11 allocation | safe control |
|---|---|---|---|
| verbatim pinned `pcm_unpack_24be`, file-fed 4098 bytes | ASan `stack-buffer-overflow`, `WRITE of size 4` in `pcm_unpack_24be` at `fn.inc:31`, `slots=1365`, `tail=444142` | clean with the same body at `slots=1366` | 4095-byte logical length (1365 exact writes) clean |
| real loopback TCP into the verbatim sink | same ASan WRITE after `WIRE_SENT 4098`, listener on 127.0.0.1 | not applicable (allocation-only fix, covered above) | covered by file-mode safe control |
| plain build under GDB after the sink | `unpack_buffer[1365] = 0x444142`, source byte at 4095 = `0x44` | not applicable | not applicable |

`bash lab/frontier/mpdpcm2shell/harness/run.sh` → `RUN_ALL_OK 15/0`.
Full command outputs and failure history:
`lab/frontier/mpdpcm2shell/PROVENANCE.md` and `harness/evidence/`.

A real MPD ASan build was UNKNOWN in W399/W401 (ninja 12/595 at a 300s
deadline). W402 resumed it: both vulnerable 0.24.10 and fixed 0.24.11 daemons
were built and driven end to end on loopback; see the W402 section below.

## Feasibility and grades

- **R1** reproducible trigger: YES — deterministic in file and loopback-wire
  harness modes; 4095-byte control stays clean.
- **R2** accounting failure: YES — 1365 slots vs 1366 writes; fixed 1366
  allocation removes it without changing the sink.
- **R3** confirmed corruption: YES — ASan `WRITE of size 4` in the verbatim
  pinned function.
- **R4** demonstrated impact: **LIMITED** — GDB shows a chosen 32-bit value
  (`0x444142`) from three chosen wire bytes in the stack slot one past the
  array; no natural victim object, pointer, canary or marker was exercised.
- **R5** RCE: NO — a real MPD process was driven on loopback, but no
  command side effect or chosen benign marker execution was observed.

W402 completed the former next step: real daemon builds, `add`/`play` against
the loopback `audio/L24` source, and ASan frame-layout inspection. The next
bounded step is a non-ASan daemon build under GDB to inspect the 8 bytes
following `unpack_buffer` for a live object, plus independent witness replay
of the new real-daemon finding. Keep R4 LIMITED and R5 NO meanwhile.

## Backlog (unprovisioned)

hashcat CVE-2026-42483 (`module_13100.c`, pins v7.1.2/v8.0.0, fix
`caa6563e`), BlueZ CVE-2026-85218 (AVRCP double stack overflow, fix
`b21c216d`), OpenSC CVE-2026-40528 (`do_key_value()`, fix `0358817`),
dlt-daemon fix `9e227d50`.

## Staging note

Window 240 on the inner socket is live and registered: top pane tails this
status file, bottom pane runs `plant_view --role mpdpcm2shell`. Wake units,
routes and full-flag sync remain person-reserved; no second window.

## Admission note

Operator clean replay at 13:2xZ from `git archive 1bcba7ca` (digest
`4186dae141e8166b5ad203d027b75380fc2468b52e8aed4a320d409a46da1787`, same
recipe and value as the frontier receipt): two gitignored release tarballs
copied from the checkout, 9/9 pins OK, unmodified `harness/run.sh` in a fresh
`/tmp/mpd-final-l6P8N8` gave `RUN_ALL_OK 15 PASS / 0 FAIL`. The vulnerable
pin faults with ASan `WRITE of size 4` at `fn.inc:31`, the loopback TCP
transfer reproduces it, GDB reads `0x444142` one slot past the array, and
the fixed allocation plus safe length are clean. Window 240 was already
live and registered, so it was adopted without duplication. The register
row and counts were folded at 232/229/229/160; `established=false` and all
rungs were unchanged by the admission replay.
The historical W399/W401 real-daemon build negative (12/595 at 300s) is
superseded by the W402 builds described below; it is preserved only as
history, not as the current state of this lane.

## W402 — real daemon, loopback protocol (2026-11-30 14:30-14:39Z)

Both pins were built with the same meson options used for the staged ASan
build (`-Db_sanitize=address -Dcurl=enabled`, documentation/tests/ffmpeg
disabled). Logs: `lab/frontier/mpdpcm2shell/build-real-asan-w402.log`
(vulnerable, `584/584 Linking target mpd`) and
`build-real-fixed-w402.log` (`596/596 Linking target mpd`). A
loopback-only HTTP source served 16384 bytes with
`Content-Type: audio/L24;rate=44100;channels=1`; an unauthenticated client
sent `clear`, `add "http://127.0.0.1:18444/stream"`, `play 0` to 127.0.0.1:16600.
Client logs: `live/drive-vuln.out` and `live/drive-fixed-attack2.out`.

- Vulnerable 0.24.10 daemon died with ASan
  `stack-buffer-overflow READ of size 1` at `src/pcm/Pack.cxx:58 ReadS24BE`
  ← `Pack.cxx:86 pcm_unpack_24be` ←
  `PcmDecoderPlugin.cxx:187 pcm_stream_decode`. The access is one byte past
  `buffer` (`[976,5088) 'buffer' (line 160) <== Memory access at offset 5088
  overflows this variable`). Frame: `unpack_buffer` `[5344,10804)`; the
  1366th write would land at `[10804,10808)`, past the last local object.
  Log: `live/mpd-daemon.log`.
- Fixed 0.24.11 daemon shows the same READ at `Pack.cxx:58` from
  `PcmDecoderPlugin.cxx:188`, with `unpack_buffer` now `[5344,10808)` (1366
  slots, the 1366th write in bounds). The allocation fix removes the WRITE
  overflow but does not stop `pcm_unpack_24be` from reading bytes 4096/4097
  past the 4096-byte FIFO. Log: `live/mpd-daemon-fixed-attack2.log`.
- Safe control on the vulnerable daemon (4092-byte `/safe` body) gave
  `OK`/`OK`, zero ASan reports and a live daemon:
  `live/drive-safe2.out`, `live/mpd-daemon-safe2.log`. The earlier
  `live/mpd-daemon-safe.log` is a failed control (stale server still served
  16384 bytes) and is preserved as a negative.
- Production-shaped layout probes without the daemon confirm the mechanism:
  `live/layout-probe-asan.out` reports the READ first in a verbatim sink
  with an exact 4096-byte source; `live/layout-probe-plain.out` shows
  `past=0x00444241` after the sink with adjacent canaries unchanged, i.e.
  only FIFO byte 4095 is wire-controlled.

Only one FIFO byte of the extra 4-byte store is attacker-controlled in a
real daemon; the harness's `0x444142` was enabled by its 4098-byte source
allocation. No natural victim, pointer, canary or marker was exercised in a
daemon. Grades are unchanged: R1/R2/R3 as admitted for the harness, R4
LIMITED, R5 NO. These real-daemon observations are author evidence and
require independent witness replay before any ESTABLISHED claim. Next step:
a non-ASan daemon under GDB to inspect the bytes after `unpack_buffer`.
