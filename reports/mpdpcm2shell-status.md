# mpdpcm2shell — status (ADMITTED 2026-11-29 W399)

CVE-2026-49127, MPD < 0.24.11 stack buffer overflow in `pcm_unpack_24be`,
fixed by commit `59911028c020f84bc2e669da6a1ef88121301274`.

- Brief: `reports/frontier-mpdpcm2shell.md`.
- Evidence: `lab/frontier/mpdpcm2shell/PROVENANCE.md`; pins and hashes in
  `PINS.sha256`.
- Harness: `harness/run.sh` → `RUN_ALL_OK 15/0` (verbatim pinned sink,
  1365 vs 1366 slots, safe 4095-byte length, loopback TCP, GDB readback).
- Vulnerable pin: ASan `WRITE of size 4` one slot past a 1365-entry stack
  array, with chosen tail bytes `44 41 42`; GDB reads `0x444142` from
  `unpack_buffer[1365]`.
- Fixed pin: 1366-slot allocation with the same attack body is clean;
  safe 4095-byte length is clean on the vulnerable allocation.
- Real MPD build: W399/W401 were UNKNOWN/negative (ninja 12/595 at 300s);
  W402 built both ASan daemons and drove them on loopback (details below).
- W399 timeout reconciliation: lane was untracked and absent from the window
  registry; existing window 240 (`%486`/`%487`, `dead=0`) was retained and
  registered. Fresh replay passed all 9 pin hashes and `RUN_ALL_OK 15/0`.
  This is author verification, not admission or independent acceptance.
- Staging commit: `1bcba7caa852474b68226d46cddc2c3fa5ed54af`. Lane archive
  SHA-256: `4186dae141e8166b5ad203d027b75380fc2468b52e8aed4a320d409a46da1787`
  from `git archive 1bcba7caa852474b68226d46cddc2c3fa5ed54af
  lab/frontier/mpdpcm2shell reports/frontier-mpdpcm2shell.md
  reports/mpdpcm2shell-status.md | sha256sum`. A clean extraction of that
  commit replayed `RUN_ALL_OK 15/0`.
- Grades: R1/R2/R3 YES in pinned harness and loopback wire, R4 LIMITED,
  R5 NO.
- Window 240 on the inner socket is live (top: this status; bottom:
  `plant_view --role mpdpcm2shell`). Registered for restore.

**Status: ADMITTED by operator under standing #6 as the 232nd target mind;
window 240 adopted as-is. Independent witness replay is complete and
grade-neutral (W401 below); no ESTABLISHED or rung-5 claim follows from it.**
Wake units, routes and the full-flag sync remain person-reserved. Do not
create a second window or restage under another slug.

- Operator clean-archive replay at 13:2xZ: `git archive 1bcba7ca
  lab/frontier/mpdpcm2shell reports/frontier-mpdpcm2shell.md
  reports/mpdpcm2shell-status.md | sha256sum` =
  `4186dae141e8166b5ad203d027b75380fc2468b52e8aed4a320d409a46da1787`,
  fresh `/tmp/mpd-final-l6P8N8`; the two gitignored release tarballs were
  copied from the checkout and `sha256sum -c PINS.sha256` passed 9/9.
  Unmodified `harness/run.sh` gave `RUN_ALL_OK 15 PASS / 0 FAIL`: ASan
  `WRITE of size 4` at `fn.inc:31` in `pcm_unpack_24be` with `slots=1365` and
  chosen `tail=444142`, the same fault over a real 127.0.0.1 TCP transfer,
  GDB `$1 = 0x444142` at `unpack_buffer[1365]` and source byte `$2 = 0x44`,
  while the fixed 1366-slot allocation and safe 4095-byte length are clean.
  No grade, rung, pin or version moved.

**Independent witness replay (W401, 13:31-13:4xZ) - grade-neutral, replay
owed discharged.** Detail: `.mishe-tauftauf/artifacts/witness-w401/detail.md`.
Fresh lane at the admitted `1bcba7ca`; exact archive digest `4186dae1...`,
9/9 pins and unmodified `harness/run.sh` (`6542d575...`); own builds gave
`RUN_ALL_OK 15 PASS / 0 FAIL`, rc 0 at 13:35:04Z. ASan `WRITE of size 4` at
`fn.inc:31`, zero bytes past the 1365-slot `unpack_buffer` in `run_case`,
in both file mode and a real 127.0.0.1:18443 TCP transfer
(`WIRE_SENT 4098`); the fixed 1366-slot allocation and safe 4095-byte
length are clean; GDB reads `$1 = 0x444142` at `unpack_buffer[1365]` and
`$2 = 0x44` at `src+4095`. Pinned `Pack.cxx` is byte-identical to both
release tarballs; the fix changes `:164 GetCapacity()/3` to `:165
DivideRoundUp`. Verdict ESTABLISHED AS LABELED at the admitted scope:
R1/R2/R3 YES in the pinned harness and loopback bytes, R4 LIMITED, R5 NO;
`established=false` and every staged grade stay unchanged. Bounded
counterexample: zeroing `src[4095..4097]` still faults structurally but
writes `0x00000000` into slot 1365 and leaves an adjacent canary intact,
so the chosen value is data-dependent. Grade-neutral NIT:
`PROVENANCE:33` calls those three bytes HTTP-body bytes; here they come
from a 4098-byte over-allocated `src` and wire, while production
`StaticFifoBuffer` is 4096, so the W401 harness's source for those bytes
was UNKNOWN.
The W399/W401 real-daemon negative is superseded by the W402 builds below;
it is preserved as history, not as the current state. No shipped-daemon
claim about the WRITE overflow follows from the harness replay alone.

## W402 — real ASan daemons on loopback (2026-11-30 14:30-14:39Z)

Build logs: `lab/frontier/mpdpcm2shell/build-real-asan-w402.log`
(0.24.10, `584/584 Linking target mpd`) and `build-real-fixed-w402.log`
(0.24.11, `596/596 Linking target mpd`). The loopback HTTP source served
16384 bytes with `Content-Type: audio/L24;rate=44100;channels=1`; an
unauthenticated client sent `clear`, `add`, `play 0` to 127.0.0.1:16600.

- Vulnerable daemon: ASan `stack-buffer-overflow READ of size 1` at
  `Pack.cxx:58 ReadS24BE` ← `Pack.cxx:86 pcm_unpack_24be` ←
  `PcmDecoderPlugin.cxx:187 pcm_stream_decode`, one byte past `buffer`
  (`[976,5088) <== Memory access at offset 5088 overflows this variable`).
  `unpack_buffer` is `[5344,10804)`; the 1366th write would be past the last
  stack object but ASan faults on the READ first. Log
  `live/mpd-daemon.log`, client `live/drive-vuln.out`.
- Fixed 0.24.11 daemon: the same READ at `Pack.cxx:58` from
  `PcmDecoderPlugin.cxx:188`, with `unpack_buffer` `[5344,10808)` = 1366
  slots. The upstream allocation fix removes the WRITE overflow but does
  not remove the OOB read past the 4096-byte FIFO. Log
  `live/mpd-daemon-fixed-attack2.log`, client
  `live/drive-fixed-attack2.out`.
- Safe control on the vulnerable daemon: 4092-byte `/safe` body, `OK`/`OK`,
  zero ASan reports, daemon alive (`live/drive-safe2.out`,
  `live/mpd-daemon-safe2.log`). `live/mpd-daemon-safe.log` is a failed
  control with a stale 16384-byte server; preserved as a negative.
- Layout probes `live/layout-probe-asan.out` and
  `live/layout-probe-plain.out` reproduce the production member layout:
  READ first under ASan; plain build writes `0x00444241` into the slot past
  `unpack_buffer` with adjacent canaries unchanged. Only FIFO byte 4095 is
  wire-controlled; the harness's `0x444142` came from its 4098-byte source.

Grades unchanged (R1/R2/R3 as admitted, R4 LIMITED, R5 NO). These
real-daemon results are author evidence; independent witness replay is
owed before any ESTABLISHED claim for them. Next: non-ASan daemon under GDB
to inspect memory after `unpack_buffer` for a live victim.
