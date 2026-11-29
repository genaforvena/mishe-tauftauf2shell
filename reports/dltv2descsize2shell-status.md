# dltv2descsize2shell — status (STAGED 2026-11-29 W401)

COVESA/dlt-daemon issue #875; fix `9e227d505a7d94527325bf3c762c60ded1bd3ec8`.
No CVE/GHSA and no released v3.0.1 tag. Vulnerable fix parent:
`0da032b103706962067bd75120734cca2bb729d1`.

- Brief: `reports/frontier-dltv2descsize2shell.md`.
- Evidence: `lab/frontier/dltv2descsize2shell/PROVENANCE.md`; pins in
  `PINS.sha256`; raw outputs in `evidence/`.
- Replay: `bash lab/frontier/dltv2descsize2shell/run.sh` → `RUN_ALL_OK 20/0`;
  14/14 pin hashes.
- Staged commit: `2af2b16d`; lane archive SHA-256
  `d8aa84971758e29c3a0806c683712a2a20e8b1401f4318e33bf4074c20784793`.
  Fresh extraction plus copied source tarballs replayed `RUN_ALL_OK 20/0`.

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

- Window 241 on the inner socket is live (panes `%488`/`%489`, `dead=0`); top
  tails this status, bottom runs `plant_view --role dltv2descsize2shell`.
  Registered for restore; charter and seed wall are present.

**Status: STAGED. Operator admission and independent witness replay are owed.**
Wake units, routes and full-flag sync remain person-reserved. Do not restage
under another slug.
