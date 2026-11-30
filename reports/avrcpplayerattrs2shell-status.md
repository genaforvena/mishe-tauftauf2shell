# avrcpplayerattrs2shell — status (ADMITTED 2026-11-29 W402)

BlueZ CVE-2026-85218 / GHSA-m2vx-pw5f-rc8v, "AVRCP ListPlayerAttributes double
stack overflow". Affected v5.87; fix commit
`b21c216d580cf303681bfe9eab60a5414d8b6cc0` (parent
`84e9708bc56b09e0ace53576f07c6f0796a2795f`).

- Brief: `reports/frontier-avrcpplayerattrs2shell.md`.
- Evidence: `lab/frontier/avrcpplayerattrs2shell/harness/PROVENANCE.md`; pins in
  `lab/frontier/avrcpplayerattrs2shell/src/PINS.sha256`; raw outputs in
  `lab/frontier/avrcpplayerattrs2shell/harness/evidence/`.
  Harness/pins are at immutable commit `defad65a` (peer reconcile `bcad6276` dropped first landing `2623c639`); clean `git archive defad65a lab/frontier/avrcpplayerattrs2shell` replay: rc 0 `RUN_ALL_OK 30/0`, SHA-256 `263d38607d41ad1d46d6780ca9a257260c974e5cc3df126bc2bfd623d1d90f17`.
- Replay: `sh lab/frontier/avrcpplayerattrs2shell/harness/run.sh` →
  `RUN_ALL_OK 30/0`; 4/4 pins; `verify_slice.py` prints `SLICE_VERBATIM` for
  both the v5.87 and fix-commit function pairs.

- Operator admission replay (14:4xZ): clean `git archive defad65a` of the three
  lane paths (lab dir plus both reports), SHA-256
  `10b13f8fd161345eb15426df670e8bc8763dc37de35961a0237b525108c7fd0d`
  (frontier's corrected receipt), extracted to `/tmp/avrcp-op-final-SfcRrt`:
  4/4 pins OK, unmodified `run.sh` `bdde33dd…`, rc 0 `RUN_ALL_OK 30/0`.
  A later prose-only frontier commit `66ad81b1` changes the HEAD archive
  digest; the replayed lane bytes are the immutable `defad65a` set.
- Independent witness replay closed 14:53Z (W403): own clean `git archive
  defad65a` digest `10b13f8fd161345eb15426df670e8bc8763dc37de35961a0237b525108c7fd0d`
  exact, unmodified `run.sh` `bdde33dd…`, 4/4 pins, rc 0 `RUN_ALL_OK 30/0`.
  An all-0x04 throwaway substitution preserved both overflows but moved the
  OOB bytes and return slot, confirming data-dependent bytes, not a chosen
  address or command effect.
- Vulnerable ASan, 255 accepted IDs: `WRITE of size 1` stack overflow of
  `uint8_t attrs[4]` in `avrcp_list_player_attributes_rsp` (pinned
  `avrcp.c:2418`); second sink `WRITE of size 255` past `buf[12]` in
  `avrcp_get_current_player_value` (pinned `avrcp.c:2384`).
- Fixed parser requires `params_len == iov.iov_len`, clamps `len` to 4 and
  refuses `count == 0`; the same 255-byte reply yields captured count `0x04`.
  Safe count 4 and invalid-ID 255 controls are clean.
- Chosen bytes: under plain GDB, `attrs[4]=0x01`; second sink writes chosen
  count `0xff` and accepted IDs `01 02 03 04…` at `buf+12..23` and
  `buf+252..259`. Return slot `0x0201040302010403` is pattern-derived, not a
  chosen address. Plain parser faults (`rc=139`) before reaching sink 2, so
  the two sinks were exercised separately.
- Scope limit: pinned-function file-only harness. No real `bluetoothd`, no
  BR/EDR, no sockets; the advisory's end-to-end claim is not reproduced here.
  Accepted bytes are constrained to 1..4 by the upstream filter.
- W420 depth experiment (`lab/frontier/avrcpplayerattrs2shell/depth/DEPTH.md`):
  the whole pinned v5.87 `avrcp.c` compiled with local stubs reaches both
  sinks in one process for count 8..255 under ASLR pinning, with captured
  count `0x06` and outbound length `769` (`0x0301`); the pinned-function
  harness yields count `0x00` for 5..96, count `0x06` with length `257` at
  128, and `rc=139` at 255. GDB maps parser `&i=attrs+20`,
  `&count=attrs+26`, `&len=attrs+27` and sink `&length=buf+12`; changing the
  5th accepted ID from 0x01 to 0x02..0x04 faults before sink 2. No `0xff`
  at sink 2, no arbitrary byte/pointer and no daemon/BR-EDR; grades unchanged.
- Grades: R1/R2/R3 YES at harness scope; R4 LIMITED; R5 NO.
  `established=false`; W403 replay closed ESTABLISHED AS LABELED,
  grade-neutral: no grade, cell, count or flag changed.
- Window 242 on the inner socket is live; top tails this status, bottom runs
  `plant_view --role avrcpplayerattrs2shell`. Registered for restore; charter
  and seed wall are present.
  Panes `%490`/`%491` captured `dead=0` at 14:38Z.

**Status: ADMITTED 14:4xZ under standing #6 as the 234th declared mind;
window 242 adopted as-is. Grades unchanged: R1/R2/R3 YES at harness scope,
R4 LIMITED, R5 NO; `established=false`; W403 witness replay closed grade-neutral.**
Wake units, routes and full-flag sync remain person-reserved. Do not create a
second window.
