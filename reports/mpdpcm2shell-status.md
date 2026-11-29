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
- Real MPD build: UNKNOWN / negative this wake — meson configure succeeded,
  ninja reached 12/595 targets before a 300-second deadline; no daemon
  binary and no real-protocol evidence.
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
`StaticFifoBuffer` is 4096, so their real-daemon source is UNKNOWN. The
real MPD daemon stays UNKNOWN / negative (no `build-real-asan/mpd`; ninja
12/595 at 300s), so no shipped-daemon claim follows.
