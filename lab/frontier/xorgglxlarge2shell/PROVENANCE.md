# xorgglxlarge2shell — lab provenance (W398, 2026-11-29)

## Claim and pins (read-only public provisioning; no external probes)

- CVE `CVE-2026-93517`, SUSE CNA, published 2026-10-28, CWE-122, CVSS v4 8.5
  (`AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H`): "A heap buffer overflow in
  handling GLX RenderLarge request where dataBytes exceeds cmdlen in X.org X
  server before 21.1.25 and XWayland before 24.1.14 ... could be triggered by
  an authenticated X client ... cause crashes or code execution in X server
  context." <https://www.cve.org/CVERecord?id=CVE-2026-93517>
- X.Org security advisory 2026-10-07: buffer allocated to `cmdlen`, `memcpy`
  copies `dataBytes`; no validation that `dataBytes <= cmdlen`. Fixed in
  xorg-server-21.1.25 / Xwayland-24.1.14, fix commit `2abe4632d793…`,
  ZDI-CAN-31833. <https://lists.x.org/archives/xorg-announce/2026-October/003747.html>
- ZDI-26-762: local privilege escalation claim, CVSS v3 7.8, 2026-10-15.
  <https://www.zerodayinitiative.com/advisories/ZDI-26-762/>
- Upstream fix `2abe4632d793314d3d5f28c19583fb76019f5ce4` adds exactly
  `if (dataBytes > cmdlen) return BadLength;` before the allocation/memcpy in
  `glx/glxcmds.c`, plus a pyxtest wire regression test. Parent
  `37a1847a60c6799aecf163a5cfa40077a9002675`. Pins: release tarballs
  `xorg-server-21.1.24.tar.gz` (vulnerable) and `xorg-server-21.1.25.tar.gz`
  (fixed) from x.org, fix patch and pinned pyxtest files from
  gitlab.freedesktop.org. SHA-256 of every pin and extra helper is in
  `PINS.sha256` (`sha256sum -c PINS.sha256` from the lane root).

## Source-bound mechanism

`glx/glxcmds.c` `__glXDisp_RenderLarge()` on 21.1.24 (verbatim slice
`harness/fn-vuln.inc`, 7304 bytes):

```c
if ((cmdlen = safe_pad(hdr->length)) < 0) return BadLength;
err = __glXGetProtocolSizeData(&Render_dispatch_info, opcode, &entry);
if (cmdlen != safe_pad(safe_add(entry.bytes + 4, extra))) return BadLength;
if (glxc->largeCmdBufSize < cmdlen) { realloc(..., cmdlen); }
memcpy(glxc->largeCmdBuf, pc, dataBytes);          /* fn-vuln.inc:112 */
```

Only the X11 request length is checked against `dataBytes`; the GL command
header's `cmdlen` is checked against the opcode's fixed size but never against
`dataBytes`. Pinned `glx/indirect_table.c` has
`Render_size_table[1] = {8, ~0}`, so opcode 1 (`glCallList`) forces
`cmdlen == 12`. The wire request sets `dataBytes = 4096`; 4084 chosen bytes
are copied past a 12-byte heap allocation. 21.1.25's verbatim slice
(`harness/fn-fixed.inc`, 7367 bytes) adds the three-line guard.

## Verbatim function harness (pinned wire bytes)

`harness/extract.py` slices only `__glXDisp_RenderLarge()` from each pinned
source file; `harness/harness.c` supplies minimal types and non-logic stubs.
`harness/make_wire.py` emits the first RenderLarge request in the exact format
of upstream `RenderLargeRequest.to_bytes()` (pinned
`pins/proto-glx-fixed.py`), with `cmdlen=12`, opcode 1, `requestNumber=1`,
`requestTotal=2`, `dataBytes=4096` (attack) or `12` (safe). The payload after
the 8-byte GL header is chosen `0x44` bytes.

| case | pin | build | observation |
|---|---|---|---|
| attack | 21.1.24 | ASan | `heap-buffer-overflow`, `WRITE of size 4096`, `0 bytes after 12-byte region`, slice line 112 |
| attack | 21.1.24 | padded layout | `CHOSEN_BYTES_AT_PLANTED_OFFSET=YES COUNT=4084 FIRST_OFFSET=12 ALLOC=12` |
| attack | 21.1.25 | ASan + layout | `RETURN=1`, no allocation, no chosen bytes past buffer |
| safe (`dataBytes=12`) | both | ASan + layout | clean, `RETURN=0`, no chosen byte past 12-byte buffer |
| opcode 999 | both | ASan | `RETURN=103`, rejected before allocation |

`bash harness/run.sh` → `RUN_ALL_OK 10 PASS / 0 FAIL`, content-based checks.
The layout build wraps `realloc`/`free` only to inspect the pinned allocation
after return; ASan builds use the real allocator. Hashes: `fn-vuln.inc`
`4420cf2f…`, `fn-fixed.inc` `0bdc9b6c…`, `wire-attack.bin` `90ffa520…`.

## Live loopback X server (real wire path)

Both release pins were configured out-of-tree:
`--enable-xvfb --enable-glx --disable-glamor --disable-xorg --disable-dmx
--disable-xwin --disable-xnest --disable-kdrive --disable-systemd-logind
--without-systemd-daemon`, with `-fsanitize=address -O0 -g` in CFLAGS/LDFLAGS.
Build prerequisites installed by provisioning: `libxfont-dev`,
`xserver-xorg-dev` (pkg-config `xfont2` and `dri` were missing). Binaries:
`build-vuln-asan/hw/vfb/Xvfb`, `build-fixed-asan/hw/vfb/Xvfb`.

`harness/realwire.py` connects only to an explicitly supplied loopback
address, performs the X11 handshake, negotiates GLX (major 149 in this build),
creates a context, calls MakeCurrent (tag 1), then sends the upstream-format
RenderLarge request. Servers started with
`-listen tcp -port <6101..6104> -ac -screen 0 640x480x24 -nolisten unix`.

| case | pin | observation |
|---|---|---|
| attack | 21.1.24 | client `SERVER_ALIVE=NO`; ASan `heap-buffer-overflow`, `WRITE of size 4096` at `glxcmds.c:2205` in `__glXDisp_RenderLarge`; server rc 1 |
| attack | 21.1.25 | X11 error code 16 (`BadLength`) pending, server alive, no ASan report |
| safe `dataBytes=12` | both | server alive, no ASan report |

`bash harness/run_real.sh` → `RUN_REAL_OK 9 PASS / 0 FAIL`. Logs in
`evidence/real-*-client.log` and `evidence/real-*-server.log`; server rc in
`evidence/real-*-server.rc`.

A plain (non-ASan) Xvfb from the same pin was started under GDB with a
breakpoint at `glxcmds.c:2207` (immediately after the memcpy). The live
process shows `LIVE_MEMCPY_DST=... BYTES=4096`, `0x44` bytes at the buffer's
offsets 8..23 and 12..27, and `OFFSET_4095=44`; the client stays connected.
`bash harness/run_gdb.sh` → `RUN_GDB_OK 3 PASS / 0 FAIL`. Logs:
`evidence/gdb-live-chosen.log`, `evidence/gdb-live-client.log`.

## Live heap-field control (W401, 2026-11-30, plain pinned Xvfb under GDB)

`harness/run_groom.sh` (new diagnostic; canonical runners unchanged) drives
three cases on 127.0.0.1:6107, display `:107`, against
`build-vuln-plain/hw/vfb/Xvfb`. `harness/groom_gdb.cmd` breaks at
`glxcmds.c:2205` (before) and `:2207` (after) the memcpy and prints the
malloc chunk header at `largeCmdBuf-16` and the adjacent chunk's size field
at `largeCmdBuf+24`. `harness/groom_client.py` sends the pinned first
RenderLarge request (`cmdlen=12`, opcode 1, `dataBytes=4096`) with eight
chosen bytes at payload data offset 24 (wire byte offset 40), sends eight
post-write CreateContext requests to force allocator activity, then probes
liveness twice.

| case | field bytes from wire | live POST_TOPSIZE | server | client |
|---|---|---|---|---|
| baseline | `0x4444444444444444` | `0x4444444444444444` | `malloc(): corrupted top size`, SIGABRT | `SERVER_ALIVE=NO` (reset), `FINAL_ALIVE=NO` |
| chosen | `0x000000000001c621` | `0x000000000001c621` | no abort | `SERVER_ALIVE=YES`, `FINAL_ALIVE=YES` |
| safe (`dataBytes=12`) | none | `0x1c621` (unchanged) | no abort | alive |

Every case showed `PRE_CHUNKSIZE=0x21` (a glibc 0x20 chunk), pristine
`PRE_TOPSIZE=0x1c621` and `PRE_DST=0x555555b2e9d0`. The chosen value was
read from the baseline case's own pre-write snapshot: wire-chosen data, not
a runtime leak from the target. Logs: `evidence/groom-{baseline,chosen,safe}-
{server,client}.log`. `bash harness/run_groom.sh` prints this differential;
it is a diagnostic, not a canonical pass/fail runner. Without the eight
post-write context requests the abort happened only after client close, so
the client probe initially saw a false alive; the final stress phase makes
the differential client-visible.

## Grades

R1 **YES** — deterministic crafted wire request into a live X server on
loopback (and into pinned functions). R2 **YES** — `cmdlen=12` vs
`dataBytes=4096`; fixed pin rejects with BadLength. R3 **YES** — ASan
WRITE-4096 at the real `glxcmds.c:2205` memcpy, plus `fn-vuln.inc:112`.
R4 **LIMITED** — 4084 chosen `0x44` bytes at offsets 12..4095 past a 12-byte
object in the layout build, and chosen bytes read back from the live Xvfb's
`largeCmdBuf` under GDB; no natural heap victim, pointer control, or
benign-marker execution. R5 **NO** —
no command side effect, no remote wire (loopback lab listener only).
W401 addition (live heap field, 2026-11-30): eight wire bytes set the glibc
top-chunk size at `largeCmdBuf+24` in the running plain Xvfb to a chosen
value and change the outcome from SIGABRT to survival under forced malloc.
That is beyond chosen bytes without a live victim, but still metadata only:
no application pointer, PC control or benign marker. **Proposed** R4 =
LIVE HEAP-FIELD (metadata), pending independent replay; the witness-verified
admitted scope remains R4 LIMITED with `established=false` until then. R5
NO. Conditions: plain non-ASan build, GDB layout with ASLR off, fresh
12-byte realloc adjacent to the top chunk; ASan builds still fault at
`glxcmds.c:2205` and fixed 21.1.25 still rejects with BadLength.


## Negatives preserved

- A repo-wide `grep` for the CVE hit unreadable lab files and timed out after
  300 s; source research used direct public URLs instead. No broad site-home
  search was repeated.
- First Xvfb configure failed on missing pkg-config `dri` and `xfont2`;
  resolved by installing `libxfont-dev` and `xserver-xorg-dev`, then rebuilding.
- Starting Xvfb with display number equal to the TCP port (`:6101`) yielded
  connection refused; display `port-6000` (`:101`) works.
- `CreateContext` has no X11 reply; treating it as reply-bearing timed out.
- X11 error packets were initially read as replies with extra data, causing
  `TimeoutError`; `recv()` now reads extra words only for replies.
- The layout build initially recursed in `__wrap_free()` (rc 139) and scanned
  a NULL buffer when the fixed pin returned early; both were repaired before
  the passing replay. One `run.sh` assertion string used the reverse order of
  the ASan `in function /path:line` format and was corrected.
