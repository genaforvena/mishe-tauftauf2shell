# mpdpcm2shell — provenance (W399, staged 2026-11-29)

## Claim and pins

- CVE-2026-49127, CWE-193 off-by-one, MPD < 0.24.11. Reporter's writeup
  <https://mstreet97.github.io/security-research/opensource/vulnerability-disclosure/cybersecurity/cve/2026/05/25/Four_Bugs_Reachable_nc.html>
  describes an unauthenticated TCP/6600 client issuing `add` + `play` against
  a loopback `audio/L24` HTTP source; a 4096-byte FIFO fill drives
  `pcm_unpack_24be()` through 1366 iterations into a 1365-entry stack array.
- CVE record <https://www.cve.org/CVERecord?id=CVE-2026-49127>,
  advisory <https://www.vulncheck.com/advisories/music-player-daemon-stack-buffer-overflow-via-pcm-unpack-24be>,
  upstream fix commit `59911028c020f84bc2e669da6a1ef88121301274` ("decoder/pcm:
  fix stack buffer overflow"), release note
  <https://www.musicpd.org/news/2026/05/mpd-0-24-11-released/>.
- Pins: release tarballs v0.24.10 (vulnerable) and v0.24.11 (fixed), SHA-256
  in `PINS.sha256`. All external pages were read-only; no off-loopback probe.

## Source-bound mechanism

`src/pinned/v0.24.10/PcmDecoderPlugin.cxx.src_decoder_plugins_PcmDecoderPlugin.cxx`
lines 160-164 allocate:

```c
StaticFifoBuffer<std::byte, 4096> buffer;
int32_t unpack_buffer[buffer.GetCapacity() / 3];   /* 4096/3 = 1365 */
```

and lines 187-189 call `pcm_unpack_24be(unpack_buffer, r.data(), r.data()+r.size())`.
`r` is rounded down to whole frames; for L24/mono/S24_P32 the frame size is 4,
so 4096 bytes passes unchanged. `Pack.cxx` lines 82-89 loop while
`src < src_end` in 3-byte strides: offsets 0,3,...,4095 give 1366 iterations
and writes to `unpack_buffer[0..1365]`. The last read touches bytes 4095,
4096, 4097; three of the four overwritten bytes come from the HTTP body.
Fix `59911028` changes only the allocation to
`DivideRoundUp(buffer.GetCapacity(), std::size_t{3})` (1366). `Pack.cxx` is
byte-identical between the two pins (`diff_rc=0`), so one verbatim sink
include is provably the same code on both sides.

## Verbatim function harness (wired bytes)

`harness/fn.inc` copies `ConstructS24`, `ReadS24BE` and `pcm_unpack_24be`
verbatim from pinned `Pack.cxx` (lines 32-41, 55-59, 81-89). It is not a
rewritten model of the loop. `harness/harness.cpp` models only the pinned
allocation size: 1365 slots for the vulnerable pin, 1366 for the fixed pin,
with a 4098-byte loopback payload whose bytes 4095..4097 are `44 41 42`.
The 4096 logical length is the full FIFO; the two extra physical bytes are
present in the same HTTP body (the reporter's PoC sends 16384 bytes).

`bash harness/run.sh` builds ASan-vuln, ASan-fixed and plain-vuln binaries and
runs: vulnerable file-mode attack (ASan `stack-buffer-overflow`, `WRITE of
size 4`, frame `pcm_unpack_24be` at `fn.inc:31`, `slots=1365`,
`tail=444142`), 4095-byte safe input (clean), fixed 1366-slot control with
the same attack body (clean), a real loopback TCP transfer of the same 4098
bytes into the verbatim sink (same ASan WRITE), and a plain GDB readback of
`unpack_buffer[1365]` after the sink. Observed GDB values:
`$1 = 0x444142` (chosen store) and `$2 = 0x44` (chosen source byte at 4095).
`ReadS24BE` passes `src[2]` as `ConstructS24(low,...)`, hence the byte order
in the resulting integer is `0x444142`, not `0x424144`.

Result at 12:28Z: `RUN_ALL_OK 15/0`. Evidence files under
`harness/evidence/`: `asan-vuln-attack.out`, `asan-vuln-safe.out`,
`asan-fixed-attack.out`, `tcp-vuln-attack.out`, `tcp-send.out`,
`gdb-chosen.out`, `wire-attack.bin`.

## Real MPD build — historical negative (W399/W401), resolved in W402

`meson setup build-real-asan src/full-0.24.10 -Db_sanitize=address ...`
succeeded (69 build targets). An early `ninja` reached only 12/595 targets
before a 300-second tool deadline, so no daemon binary then existed. W402
resumed that build to completion; see the W402 section at the end. The early
negative is preserved as history, not as the current state.

## W399 timeout reconciliation (2026-11-29 13:15-13:17Z)

W399 ended UNKNOWN after writing the lane artifacts and creating window 240,
before committing the lane, registering the window or sending the operator DM.
This wake found the artifacts present but untracked, no MPD registry row, and
the existing window still live with panes `%486`/`%487` (`dead=0`). It reused
that window rather than creating a duplicate, added the restore row, and left
the staged grades unchanged.

Independent local replay in this wake: `sha256sum -c PINS.sha256` passed all
9 pinned files; vulnerable/fixed `Pack.cxx` compared byte-identical; no
`build-real-asan/mpd` binary exists; `bash harness/run.sh` returned
`RUN_ALL_OK 15/0`. The replay again observed ASan `WRITE of size 4` at
`fn.inc:31` in both file and loopback modes and GDB `0x444142` at
`unpack_buffer[1365]`. This confirms the staged harness result, not a real
MPD daemon path or an independent witness verdict.

The tracked lane was committed as
`1bcba7caa852474b68226d46cddc2c3fa5ed54af`. Its reproducible archive digest is
`4186dae141e8166b5ad203d027b75380fc2468b52e8aed4a320d409a46da1787`, computed
from this exact recipe at that commit:

```sh
git archive 1bcba7caa852474b68226d46cddc2c3fa5ed54af \
  lab/frontier/mpdpcm2shell \
  reports/frontier-mpdpcm2shell.md \
  reports/mpdpcm2shell-status.md | sha256sum
```

A temporary clean extraction of the same archive reran the unmodified
`harness/run.sh` and returned `RUN_ALL_OK 15/0`. The ignored window registry
was updated in place, not forced into Git; window 240 remained live with both
panes `dead=0` after the replay.

## Grades

- R1 YES — deterministic trigger: same body faults both file and loopback
  wire paths, 4095-byte control does not.
- R2 YES — 1365 allocated slots vs 1366 executed writes; fixed 1366 clean.
- R3 YES — ASan stack-buffer-overflow `WRITE of size 4` in the verbatim
  pinned sink, in file and loopback modes.
- R4 LIMITED — three chosen HTTP-body bytes land as a chosen 32-bit value in
  the stack slot one past `unpack_buffer` (GDB `0x444142`); no natural victim
  object, pointer, canary or benign marker was exercised in a real daemon.
- R5 NO — no command execution and no chosen benign marker; a real daemon was
  driven in W402, but only on loopback and with no command side effect.

## Negatives preserved

- First replay attempt had `printf` after the sink, so ASan aborted before
  the HARNESS facts were printed (4/15 checks failed). Fixed by printing
  configuration and tail bytes before the sink call; not a product change.
- First GDB expectation used `0x424144`; the pinned `ReadS24BE` argument
  order yields `0x444142`. Corrected the check, not the pinned sink.
- Early real-daemon build timeout (12/595 at 300s): UNKNOWN then, resolved by
  the W402 builds. First fixed-daemon test carried a restored `/safe` queue
  item; repeated with `clear`/`play 0` and a fresh state file. First safe
  control used a stale 16384-byte HTTP server; repeated with a verified
  4092-byte `/safe` body.
- No attempt was made against any non-loopback address or live MPD service.

## W402 real-daemon provisioning and results (2026-11-30 14:20-14:39Z)

The vulnerable build resumed from the existing `build-real-asan` tree:
`ninja -C build-real-asan -j2 mpd` → `584/584 Linking target mpd` at 14:29Z
(`build-real-asan-w402.log`). The fixed build extracted `v0.24.11.tar.gz`
into `src/full-0.24.11`, configured with the same options
(`build-real-fixed-setup-w402.log`) and linked at 14:37Z
(`build-real-fixed-w402.log`, `596/596`). Both daemons used `live/mpd.conf`
(127.0.0.1:16600, no password, null output). The HTTP source
`live/http_source.py` binds only 127.0.0.1:18444 and serves either 16384
bytes (`/stream`) or 4092 bytes (`/safe`) with
`Content-Type: audio/L24;rate=44100;channels=1`. The client `live/drive.py`
sends `clear`, `add`, `play 0` without authentication.

Vulnerable daemon (`live/mpd-daemon.log`, `live/drive-vuln.out`):
ASan `stack-buffer-overflow READ of size 1` at `Pack.cxx:58 ReadS24BE` ←
`Pack.cxx:86 pcm_unpack_24be` ← `PcmDecoderPlugin.cxx:187 pcm_stream_decode`;
one byte past `buffer` at frame offset 5088 (`[976,5088) 'buffer' (line 160)
<== Memory access at offset 5088 overflows this variable`). The frame lists
`unpack_buffer` at `[5344,10804)`, a 256-byte gap after the FIFO.

Fixed daemon (`live/mpd-daemon-fixed-attack2.log`,
`live/drive-fixed-attack2.out`): the same READ at `Pack.cxx:58` from
`PcmDecoderPlugin.cxx:188`; `unpack_buffer` is now `[5344,10808)` (1366
slots). The upstream allocation fix removes the extra WRITE but not the OOB
READ of FIFO bytes 4096/4097.

Safe control (`live/mpd-daemon-safe2.log`, `live/drive-safe2.out`): 4092-byte
body, zero ASan reports, daemon alive. Failed control
`live/mpd-daemon-safe.log` (stale 16384-byte server) is preserved.

Layout probes: `live/layout_probe.cpp` with the real member order and an
exact 4096-byte source reports the READ first under ASan
(`live/layout-probe-asan.out`); `live/layout_probe_plain.cpp` reads
`past=0x00444241` after the sink with canaries unchanged
(`live/layout-probe-plain.out`). Only FIFO byte 4095 is wire-controlled in a
real daemon; the harness's three chosen bytes came from its 4098-byte
source allocation. Grades remain as admitted (R1/R2/R3 harness, R4 LIMITED,
R5 NO); the new real-daemon observations are author evidence and need
witness replay before any ESTABLISHED claim.
