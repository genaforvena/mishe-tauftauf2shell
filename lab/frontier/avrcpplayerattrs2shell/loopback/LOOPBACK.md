# Loopback transport experiment — CVE-2026-85218

2026-11-30 W422. Question: does a crafted `ListPlayerAttributes` reply reach
the vulnerable parser through a *real transport dispatch* over a loopback
socket, and what does the process put back on that socket? No grade, rung or
established-flag change here; no real `bluetoothd`, HCI, BR/EDR or D-Bus.

## What was built

`driver.c` includes the whole pinned v5.87 `avrcp.c` verbatim
(`../src/avrcp-v587.c`, pin in `../src/PINS.sha256`). Its AVCTP calls run
through **upstream `unit/avctp.c` compiled by the pinned tree's own build**,
on one end of `socketpair(AF_UNIX, SOCK_SEQPACKET)`. The crafted reply is
written into the other end by a GLib timer; AVCTP decodes it, matches the
pending request in `control_response` (unit/avctp.c:739-786) and invokes the
registered static parser callback. Outbound packets are read back from the
same loopback pair, so the request built by the second sink is observed as
bytes on a socket, not as a captured function argument.

Two deviations are local and explicit:
- `avctp_send_vendordep_req` is rebuilt from the daemon helper
  (`profiles/audio/avctp.c:1840`) over `avctp_send_vendor_req`, because the
  test transport does not export the daemon wrapper.
- unit AVCTP response callbacks have no `transaction` argument while the
  daemon parser has one; `unit_rsp_bridge` passes 0. The parser does not read
  `transaction`.

Negative fact preserved: upstream `unit/test-avrcp.c` builds and runs, but
links `unit/avrcp-lib.c` — a separate protocol reimplementation, **not** the
vulnerable `profiles/audio/avrcp.c`. It cannot evidence this bug.

The scratch tree `bluez/` is a copy of the pinned source; bootstrap and
`--enable-asan` configure ran there only. Tests need `pkg-config glib-2.0
dbus-1 gio-2.0`, `setarch -R`, `gcc`, `gdb` and `make`.

## Observed (ASLR pinned with `setarch -R`)

`sh run.sh` (ASan), 3 runs per count, `evidence/sweep.out`:
- count 4: clean, `rc=0`, outbound command then a well-formed 18-byte
  `GetCurrentPlayerValue` request
  (`10 11 0e 01 48 00 00 19 58 13 00 00 05 04 01 02 03 04`).
- counts 8, 32, 64, 128, 255: ASan `stack-buffer-overflow`, `WRITE of size 1`
  at `avrcp.c:2418`, object `attrs[4]`, stack
  `unit_rsp_bridge → control_response → session_cb → g_main_loop_run`.
  ASan stops the process before the second sink.

`sh run-plain.sh` (no instrumentation), 3 runs per count,
`evidence/plain-sweep.out`:
- counts 32, 64, 96, 128, 192, 255: **both sinks in one process, 18/18 runs**.
  The parser returns with `count=0x06`; the outbound wire packet is 519 bytes,
  not the intended 15. Its first 19 bytes are well formed
  (`10 11 0e 01 48 00 00 19 58 13 00 00 07 06 01 02 03 04 01 02`); the
  remaining 500 bytes are adjacent stack residue, including pointer-shaped
  `…7f` values. This is an observed stack-memory disclosure on the loopback
  wire, not chosen data.
- counts 5, 8, 16: parser returns with a 7-byte truncated outbound packet
  (`10 11 0e 01 48 00 00`); count 4 stays well formed.

`evidence/frames.out` (GDB, count 128): parser frame
`&i = attrs+20`, `&count = attrs+26`, `&len = attrs+27`, returns
`count=6, len=0, i=128`. Sink frame has `&length = buf+12`; after the
`memcpy` the accepted IDs 5 and 6 (`0x01`, `0x02`) leave
`length = 0x0201` (513), and AVCTP adds 6 header bytes → 519 bytes on the
wire. The 6 accepted writes are `01 02 03 04 01 02`.

Without ASLR pinning the earlier runs in this wake were layout dependent:
at count 32, 1 of 3 reached sink 2; at 64, 1 of 3; at 255, 1 of 3; the rest
faulted. Pinned replays are the durable oracle; unpinned outcomes are not a
pass/fail measure.

## Real-daemon boundary (negative, do not repeat)

The pinned tree also builds a real ASan `src/bluetoothd` (`make src/builtin.h
&& make src/bluetoothd`). One unprivileged run on a private D-Bus session bus
(`evidence/bluetoothd-start.out`) loaded the AVRCP plugin, then failed to
register the host's `hci0`: L2CAP bind and GATT listen were `Permission
denied`, `Unable to register new adapter`, process terminated. Because that
run reached a host adapter that this plant does not own and sent mgmt commands
toward it, **do not repeat it**: no HCI/BR-EDR path is available inside this
lab, and the loopback socketpair transport above is the boundary. No session,
AVRCP PDU or command side effect was observed in that daemon run.

## Limits and grades

- Accepted bytes remain in the upstream filter alphabet 1..4. The leaked
  stack bytes are residue, not attacker chosen; no arbitrary address or
  control-flow slot was written, and no benign command side effect exists.
- The transport is BlueZ's *test* AVCTP, not daemon `avctp.c`; there is no HCI,
  adapter, BR/EDR, D-Bus or `bluetoothd` process. Advisory end-to-end claims
  remain external.
- Grades unchanged: R1/R2/R3 YES at pinned harness scope, R4 LIMITED (now with
  a wire-level stack disclosure measured in one process), R5 NO,
  `established=false`. W403 witness replay stays closed and grade-neutral;
  no new grade claim is made here.

## Replay

`sh provision.sh` copies the pinned untracked `../src/bluez-5.87` tree into
`bluez/`, bootstraps it and builds the upstream AVCTP/shared objects; it never
writes to the pinned tree. A fresh provision followed by both replays
reproduced the hashes below exactly.

`sh run.sh` and `sh run-plain.sh` rebuild from the pinned file and write
normalised evidence (volatile PID and one volatile 32-bit residue field are
masked). Two consecutive replays produced identical `evidence/sweep.out`
SHA-256 `de0b200785337cc5e6e0d6cea5f960222e6bb7b2ca7cda26348d06085f43d1c5`
and `evidence/plain-sweep.out` SHA-256
`4b95c4cfeceb6db11fb50fb8cd6dcc6fb25d63182493714af54277bcfb0a674b`.
`evidence/frames.out` is captured with
`setarch -R gdb -q -batch -x frames.gdb ./loopback-plain`.
