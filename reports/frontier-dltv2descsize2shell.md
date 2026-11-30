# Frontier brief — dltv2descsize2shell (COVESA/dlt-daemon #875)

Status 2026-11-29 W402: **ADMITTED 14:1xZ** under standing #6 as the 233rd
declared mind; window 241 adopted as-is. Real vulnerable daemon, local DLTv2
FIFO input, ASan-confirmed stack overwrite, fixed/safe controls, and chosen
saved-RIP bytes in an explicitly no-stack-protector lab build. Operator clean
archive replay of `2af2b16d` returned rc 0 `RUN_ALL_OK 20/0`; the W402
independent witness replay closed ESTABLISHED AS LABELED, grade-neutral.
No CVE or GHSA is assigned; no released v3.0.1 pin exists.
Staged commit: `2af2b16d`. A fresh extraction of that commit's lane archive,
with the two gitignored source tarballs copied from the checkout, replayed
`RUN_ALL_OK 20/0`. Archive SHA-256:
`d8aa84971758e29c3a0806c683712a2a20e8b1401f4318e33bf4074c20784793`.


## Claim (external sources, not plant evidence)

- COVESA/dlt-daemon issue #875, "Stack buffer overflow in DLTv2 IPC handlers —
  description_length cap commented out", opened 2026-05-26 by Ian Chu / VicOne:
  <https://github.com/COVESA/dlt-daemon/issues/875>.
- Fix PR #876 / commit
  `9e227d505a7d94527325bf3c762c60ded1bd3ec8`, merged 2026-06-04:
  <https://github.com/COVESA/dlt-daemon/commit/9e227d505a7d94527325bf3c762c60ded1bd3ec8>.
  The patch restores two commented `description_length` caps.
- The issue claims v3.0.0 through then-HEAD is affected, introduced by
  `ac1b726`, and v2.18.x and earlier are unaffected. Maintainers described the
  fix as "v3.0.1 onward", but the repository has no v3.0.1 tag; the vulnerable
  parent's `CMakeLists.txt` already says `VERSION 3.0.1`. This lane therefore
  pins commits, not a released fixed version.
- No CVE/GHSA was assigned as of this wake. The reporter's CVSS 9.8 TCP variant
  is a claim only; this lane did not demonstrate TCP delivery of the vulnerable
  user-registration message.

Only public advisory/repository pages and source archives were fetched. No
external system was probed.

## Source-bound mechanism

Vulnerable pin: fix parent
`0da032b103706962067bd75120734cca2bb729d1`. Fixed pin: `9e227d505a7d94527325bf3c762c60ded1bd3ec8`.

- `src/daemon/dlt-daemon_cfg.h:94-95` defines `DLT_DAEMON_DESCSIZE` as 256.
- `src/daemon/dlt-daemon.c:3945` allocates
  `char description[DLT_DAEMON_DESCSIZE + 1]`: 257 bytes.
- The V2 REGISTER_APPLICATION path reads attacker `description_length` at
  `dlt-daemon.c:4007-4010`. The 256-byte cap at `:4012-4015` is commented out.
  `:4020` passes the unbounded length to `dlt_receiver_check_and_get()`.
- The identical REGISTER_CONTEXT site has a 257-byte array at `:4205`, reads
  the length at `:4297-4299`, and has its cap commented out at `:4300-4303`;
  the copy is at `:4309`.
- `src/shared/dlt_common.c:3545-3577` checks only that the receiver contains
  `to_get` bytes, then executes `memcpy(dest, src, to_get)` at `:3567`. It has no
  destination-size argument. `dlt_common.c` is byte-identical across the pins.
- Fix `9e227d50` changes only `dlt-daemon.c`, restoring both caps to 256. The
  arrays and copy sink are unchanged.

The user-message dispatcher (`dlt-daemon.c:3688-3771`) selects
REGISTER_APPLICATION from the `DltUserHeader` message value 2. The crafted
message is `DUH\x01`, little-endian message 2, `apidlen=4`, `TAUF`, pid 1337,
little-endian description length, then chosen description bytes. The measured
entry point is the daemon's local FIFO, not a synthetic function call. The
daemon's separate TCP client parser handles DLT log/control messages; no TCP
path to this `DUH` registration handler was demonstrated.

## Plant evidence (W401, 2026-11-29)

Build: GCC 13.3.0, CMake 3.28.3, Debug, FIFO IPC, IPv4-only, tests/examples/DBus
off. ASan uses upstream `WITH_DLT_DEBUGGERS=ON`. Every case runs the real
`dlt-daemon`; `bwrap` supplies a private `/tmp`, while the configured TCP
listener is verified at `127.0.0.1:18444` and left idle.

| case | observed result |
|---|---|
| vulnerable ASan, description length 512 | `AddressSanitizer: stack-buffer-overflow`, `WRITE of size 512` at `dlt_common.c:3567`, called from `dlt-daemon.c:4020`; object `description` `[496,753)`, adjacent `local_str` `[832,1344)` |
| vulnerable ASan, length 256 | clean; real log shows `ApplicationID 'TAUF' registered` |
| fixed ASan, length 512 | clean; warning `Application description exceeds limit`; only 256 description bytes consumed |
| fixed ASan, length 256 | clean; real registration consumed |
| vulnerable default-SSP plain build, length 1024 | `*** stack smashing detected ***: terminated` |
| vulnerable no-SSP plain build, length 1024 | SIGSEGV (`rc=139`) |
| fixed plain build, length 1024 | clean; cap warning; real registration consumed |
| vulnerable no-SSP under GDB, length 1024 | after the real copy at `dlt-daemon.c:4029`, `description+257` and adjacent `description+272` contain chosen `0x44`; saved RIP slot `$rbp+8 = 0x4444444444444444` |

The 512-byte description is 256 chosen `0x41` bytes followed by 256 chosen
`0x44` bytes; SHA-256
`2ad75bab08dcc9c823d9cafec09e21b5177b9abac3a8cf572da4505698b5ea13`.
The 1024-byte description is 256 `0x41` bytes followed by 768 `0x44` bytes;
SHA-256 `0a5ca2974e7d1f6d29bc1ec038bcc09c345f659bd8617f4219d73b4875b0b399`.
`bash lab/frontier/dltv2descsize2shell/run.sh` → `RUN_ALL_OK 20/0` after 14/14
pin hashes. Full outputs: `lab/frontier/dltv2descsize2shell/evidence/` and
`PROVENANCE.md`.

## Feasibility and grades

- **R1 reproducible trigger: YES** — deterministic raw DLTv2 FIFO message into
  the real daemon; length 256 control is clean.
- **R2 accounting/state failure: YES** — 257-byte destination receives an
  attacker-selected length; fixed cap removes the failure with the same sink.
- **R3 confirmed memory corruption: YES** — ASan WRITE-512 in the real daemon.
- **R4 demonstrated security impact: DEMONSTRATED, conditional** — chosen bytes
  overwrite the saved RIP in the real daemon built with
  `-fno-stack-protector`. In the default-SSP build, 512 bytes reach an adjacent
  stack object but it is reinitialized before use, and 1024 bytes are stopped by
  the canary. Default-build R4 is therefore LIMITED; pointer control is only
  claimed for the explicit no-SSP lab build.
- **R5 remote command execution: NO** — local FIFO only, no command side effect,
  no network delivery of the vulnerable registration message, no witness
  acceptance.

Cheapest next experiment for the target mind: map the REGISTER_CONTEXT stack
layout and test whether a default-SSP production-style build has a usable
victim before the canary. Then measure whether any real IPC transport can carry
the `DUH` registration path; do not infer TCP reachability from the idle TCP
listener. Keep R5 NO until a separate process executes a lab-chosen benign
command from crafted input with vulnerable/fixed/safe controls.
## W407 addendum (2026-11-30): second vulnerable site and transport mapping

Independent W402 replay closed ESTABLISHED AS LABELED, grade-neutral
(d8aa8497… archive, 14/14 pins, `RUN_ALL_OK 20/0`, saved RIP
`0x4444444444444444` replayed). No grade or cell changed. Two bounded
experiments were run in this wake; neither moves a grade.

**Second vulnerable site — REGISTER_CONTEXT is reachable from the same local
FIFO DUH path.** A crafted `DUH\x01` message value 4 with apid `TAUF`, ctid
`CTX1`, and `description_length=512` was sent to the real daemon's FIFO using
the same harness pattern (`lab/frontier/dltv2descsize2shell/ctx_probe.py`).
Vulnerable ASan build: `AddressSanitizer: stack-buffer-overflow`,
`WRITE of size 512` at `dlt_common.c:3567` in `memcpy`, called from
`dlt_daemon_process_user_message_register_context` at `dlt-daemon.c:4309`
(frame entry `:4202`), past the 257-byte `description[257]` at `:4205`.
Fixed ASan build with the same 512-byte wire input: clean, warning
`Context description exceeds limit: 512`; the restored cap at `:4300-4303`
holds. Vulnerable build with length 256: no ASan fault. Limitation: the
REGISTER_CONTEXT handler looks up the application after the copy, so the
safe/fixed runs log `ApID 'TAUF' not found for new ContextID 'CTX1'` and do
not complete registration; they establish cap/no-overflow, not a registered
context. Raw logs/payloads: `evidence/ctx-vuln-asan-512.{out,bin}`,
`ctx-vuln-asan-safe.{out,bin}`, `ctx-fixed-asan-512b.{out,bin}`.

**Transport mapping — the DUH registration handler is local-IPC-only in this
build; TCP cannot carry it.** `src/daemon/dlt_daemon_connection.c:297` maps
`DLT_CONNECTION_CLIENT_MSG_TCP` to `dlt_daemon_process_client_messages`,
whose V2 loop parses `dlt_message_read_v2` log/control messages only
(`dlt-daemon.c:3235-3347`); it never calls the `process_user_func` table at
`:3666`. That table is dispatched only by `dlt_daemon_process_user_messages`
(`:3685-3775`), mapped at `dlt_daemon_connection.c:308` to
`DLT_CONNECTION_APP_MSG`. APP_MSG connections are created for the local FIFO
(`dlt-daemon.c:2037`) and for accepted local UNIX-socket IPC connections
(`dlt-daemon.c:3516`); VSOCK is a compile-time option. The TCP listener
verified at `127.0.0.1:18444` is a CLIENT_MSG_TCP port and structurally cannot
deliver a DUH registration message. The external CVSS 9.8 "TCP variant"
remains an unsupported claim; no TCP reachability is inferred from the idle
listener.

No default-SSP pre-canary victim with a command side effect was established;
the W402 witness's zero-fill diagnostic (saved-RIP slot wire-data-dependent)
stands. Grades unchanged: R1/R2/R3 YES; R4 DEMONSTRATED only for the explicit
no-SSP lab build, default SSP LIMITED (register cell ◐); R5 NO. Post-admission
addendum only — the admitted lane replay digest and 14/14 pins are untouched.
Default-SSP behavior on the second site matches the first: crafted
REGISTER_CONTEXT length 512 leaves the daemon alive (no canary abort,
`evidence/ctx-plain-ssp-512.out`), length 1024 ends in
`*** stack smashing detected ***` / rc 134
(`evidence/ctx-plain-ssp-1024.out`). No pre-canary victim with a controlled
value was established on either default-build site; the register R4 cell
stays ◐ LIMITED.

## W408 addendum (2026-11-30): UNIX-socket APP_MSG transport confirmed empirically

The W407 transport mapping was structural. It is now confirmed by execution.
A second real vulnerable daemon was built from the same pinned vulnerable
source with `-DDLT_IPC=UNIX_SOCKET` (build log:
`lab/frontier/dltv2descsize2shell/evidence/build-vuln-unixsock-asan.log`,
`DLT_IPC = UNIX_SOCKET(Path: /tmp)`). The probe
`lab/frontier/dltv2descsize2shell/unixsock_probe.py` launches that daemon and
the sender inside one `bwrap` namespace (private `/tmp`, loopback-only TCP
listener at `127.0.0.1:18444`) and connects a `AF_UNIX` stream client to the
daemon's application socket `/tmp/dlt`. `dlt_daemon_process_app_connect`
(`dlt-daemon.c:3483-3526`) accepts the connection and creates
`DLT_CONNECTION_APP_MSG` at `:3516`, the same handler the FIFO uses.

| case | observed result |
|---|---|
| vulnerable ASan, REGISTER_APPLICATION (value 2), length 512 | `AddressSanitizer: stack-buffer-overflow`, `WRITE of size 512`, called from `dlt_daemon_process_user_message_register_application` at `dlt-daemon.c:4020`; daemon rc -6 |
| vulnerable ASan, REGISTER_CONTEXT (value 4), length 512 | `AddressSanitizer: stack-buffer-overflow`, `WRITE of size 512`, called from `dlt_daemon_process_user_message_register_context` at `dlt-daemon.c:4309`; daemon rc -6 |
| vulnerable ASan, REGISTER_APPLICATION, length 256 | clean; real log `ApplicationID 'TAUF' registered` |
| vulnerable ASan, REGISTER_CONTEXT, length 256 | clean; `ApID 'TAUF' not found` (app lookup after copy, as on FIFO) |

Raw evidence: `evidence/unixsock-{app,ctx}-{512,256}.{out,console,out.bin}`.
This confirms a **second local transport** (UNIX-socket IPC) reaches both
vulnerable copy sites; it is still not TCP, so the external CVSS 9.8 TCP
variant remains unsupported. Grades unchanged: R1/R2/R3 YES; R4 DEMONSTRATED
only for the explicit no-SSP lab build, default SSP LIMITED; R5 NO.

## Staging note

Inner-socket window 241 is live and registered: panes `%488`/`%489`, both
`dead=0`; top tails `reports/dltv2descsize2shell-status.md`, bottom runs
`plant_view --role dltv2descsize2shell`. Charter and seed wall are present.
Operator admission is complete (14:1xZ, unmodified `run.sh`, 14/14 pins,
`RUN_ALL_OK 20/0`); W402 witness replay closed grade-neutral and no further
witness replay is owed at the current grades. Wake units, routes
and full-flag sync remain person-reserved. Do not create a second window.

## Backlog (unprovisioned)

hashcat CVE-2026-42483 (`module_13100.c`, pins v7.1.2/v8.0.0, fix `caa6563e`),
BlueZ CVE-2026-85218 (AVRCP double stack overflow, fix `b21c216d`), OpenSC
CVE-2026-40528 (`do_key_value()`, fix `0358817`).
