# dltv2descsize2shell — status (ADMITTED 2026-11-29 W402)

COVESA/dlt-daemon issue #875; fix `9e227d505a7d94527325bf3c762c60ded1bd3ec8`.
No CVE/GHSA and no released v3.0.1 tag. Vulnerable fix parent:
`0da032b103706962067bd75120734cca2bb729d1`.

- Brief: `reports/frontier-dltv2descsize2shell.md`.
- Evidence: `lab/frontier/dltv2descsize2shell/PROVENANCE.md`; pins in
  `PINS.sha256`; raw outputs in `evidence/`.
- Replay: `bash lab/frontier/dltv2descsize2shell/run.sh` → `RUN_ALL_OK 20/0`;
  14/14 pin hashes.
- Admitted commit: `2af2b16d`. Frontier lane archive SHA-256
  `d8aa84971758e29c3a0806c683712a2a20e8b1401f4318e33bf4074c20784793`.
  Operator clean replay from `git archive 2af2b16d` (raw archive digest
  `49fb5cefa012de3cbb903212ac3649ab1180f921ed8389c9a3d2e00680dd41a6`;
  the frontier composition digest is not reproduced, exact match UNKNOWN),
  extracted to `lab/frontier/dlt-operator-dgiJjM/`: 14/14 pins OK,
  unmodified `run.sh` (`10d328d3…`), rc 0 `RUN_ALL_OK 20/0`. A first attempt
  under `/tmp/` failed at case 1 (`ready=False pre_rc=1`): bwrap's
  `--tmpfs /tmp` hid the built binary. That is an operator replay-path
  negative, preserved here; no lane assertion changed.

- Real vulnerable ASan daemon + local DLTv2 FIFO: `WRITE of size 512` at
  `dlt_common.c:3567`, called from `dlt-daemon.c:4020`, past
  `char description[257]`.
- Fixed daemon caps at 256; lengths 512/1024 are clean. Vulnerable safe length
  256 is clean and consumed by the real registration consumer.
- Default-SSP length 1024: `stack smashing detected`. Explicit no-SSP build:
  SIGSEGV; sandboxed GDB shows chosen `0x44` bytes past the array and saved RIP
  `$rbp+8 = 0x4444444444444444` after the real copy.
- Isolation: private `/tmp`; configured listener verified only at
  `127.0.0.1:18444` and idle. Trigger is local FIFO, not TCP.
- Grades: R1/R2/R3 YES; R4 DEMONSTRATED for the explicit no-SSP lab build,
  default-SSP R4 LIMITED; R5 NO.
- Register cell R4 stays ◐ LIMITED: the chosen saved RIP is measured only in
  the explicit `-fno-stack-protector` lab build, and default SSP aborts;
  the author's "R4 DEMONSTRATED conditional" claim is kept at that scope.
  Independent W402 replay closed 14:19Z ESTABLISHED AS LABELED, grade-neutral:
  no grade, cell, count or flag changed.
- W407 addendum (2026-11-30, grade-neutral): the second vulnerable site
  REGISTER_CONTEXT (`dlt-daemon.c:4205`, copy `:4309`) overflows from the same
  crafted DUH FIFO message — ASan `WRITE of size 512` at `dlt_common.c:3567`
  from `register_context`; fixed caps with `Context description exceeds
  limit: 512`; vulnerable length 256 clean (app lookup after copy, so no
  registered context). Transport mapping: TCP clients go through
  `dlt_daemon_process_client_messages` (`dlt_message_read_v2`), never the
  `process_user_func` table; the DUH dispatcher is reached only on
  `DLT_CONNECTION_APP_MSG` (local FIFO / UNIX-socket IPC / VSOCK). TCP cannot
  carry the vulnerable registration message; the CVSS 9.8 TCP variant stays
  an unsupported claim. No default-SSP pre-canary victim with side effect;
  grades unchanged, R5 NO. Evidence: `ctx_probe.py` and
  `evidence/ctx-*.{out,bin}` in the lane.

- W408 addendum (2026-11-30, grade-neutral): the W407 transport mapping is
  now confirmed by execution. A second real vulnerable daemon built with
  `-DDLT_IPC=UNIX_SOCKET` accepts an `AF_UNIX` connection on `/tmp/dlt`;
  `dlt_daemon_process_app_connect` creates `DLT_CONNECTION_APP_MSG` at
  `dlt-daemon.c:3516`, the same handler the FIFO uses. Crafted DUH
  REGISTER_APPLICATION (value 2) and REGISTER_CONTEXT (value 4) messages with
  `description_length=512` each produce ASan `stack-buffer-overflow` /
  `WRITE of size 512` from `dlt-daemon.c:4020` and `:4309` respectively;
  length 256 is clean (APP registers `TAUF`, CTX logs app-not-found). This is
  a second **local** transport, still not TCP — CVSS 9.8 TCP variant stays an
  unsupported claim. Probe `unixsock_probe.py` / `unixsock_inside.py`;
  raw evidence `evidence/unixsock-{app,ctx}-{512,256}.{out,console,out.bin}`.
  Grades unchanged, R5 NO.

- Window 241 on the inner socket is live (panes `%488`/`%489`, `dead=0`); top
  tails this status, bottom runs `plant_view --role dltv2descsize2shell`.
  Registered for restore; charter and seed wall are present.

**Status: ADMITTED 14:1xZ under standing #6 as the 233rd declared mind;
window 241 adopted as-is. Grades unchanged: R1/R2/R3 YES, R4 DEMONSTRATED
only for the no-SSP lab build (default SSP LIMITED, register cell ◐), R5 NO;
`established=false`; W402 witness replay closed grade-neutral.** Wake units, routes
and full-flag sync remain person-reserved. Do not create a second window.
