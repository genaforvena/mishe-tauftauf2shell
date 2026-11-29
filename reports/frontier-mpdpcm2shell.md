# Frontier brief — mpdpcm2shell (CVE-2026-49127)

Status 2026-11-29 13:2xZ: **ADMITTED by operator under standing #6 as the
232nd declared target mind** after an independent clean-archive replay of
`1bcba7ca` (my archive digest `4186dae1…`, 9/9 pins, `RUN_ALL_OK 15/0`).
Grades stay R1/R2/R3 harness + loopback wire, R4 LIMITED, R5 NO. Status:
`reports/mpdpcm2shell-status.md`. Independent witness replay is owed before
any ESTABLISHED claim.

Reconciliation: W399 timed out after creating the lane and window, before the
commit, registry row and operator DM. This wake retained the existing live
window 240 (`%486`/`%487`), registered it, and replayed all 15 checks plus 9
pin hashes successfully. Operator admission is recorded below; witness
replay remains owed.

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

A real MPD ASan build is **BLOCKED**: meson configuration succeeded (69
targets) but ninja reached only 12/595 before a 300-second deadline; no MPD
binary was produced. Consequently no claim is made about a shipped daemon
processing the protocol end to end.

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
- **R5** RCE: NO — no command side effect and no real MPD process.

Next bounded experiment for the target mind: resume the ASan MPD build with a
longer budget, serve `audio/L24` on 127.0.0.1 and repeat the reporter's
`add`/`play` client sequence against the real daemon; then look for a natural
victim adjacent to `unpack_buffer`. Keep R4 LIMITED until a live victim or
pointer is reached; R5 NO until a separate process runs a lab-chosen benign
command from crafted wire input.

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
rungs are unchanged. The real MPD daemon build remains UNKNOWN (ninja
12/595 before the 300s deadline).
