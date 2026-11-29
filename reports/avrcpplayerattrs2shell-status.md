# avrcpplayerattrs2shell — status (STAGED 2026-11-29 W402)

BlueZ CVE-2026-85218 / GHSA-m2vx-pw5f-rc8v, "AVRCP ListPlayerAttributes double
stack overflow". Affected v5.87; fix commit
`b21c216d580cf303681bfe9eab60a5414d8b6cc0` (parent
`84e9708bc56b09e0ace53576f07c6f0796a2795f`).

- Brief: `reports/frontier-avrcpplayerattrs2shell.md`.
- Evidence: `lab/frontier/avrcpplayerattrs2shell/harness/PROVENANCE.md`; pins in
  `lab/frontier/avrcpplayerattrs2shell/src/PINS.sha256`; raw outputs in
  `lab/frontier/avrcpplayerattrs2shell/harness/evidence/`.
  Lane files are in HEAD at `defad65a` (harness/pins restored after peer reconcile `bcad6276` dropped `2623c639`; reports at `c7d11665`). Clean `git archive HEAD` replay of the three lane paths: rc 0 `RUN_ALL_OK 30/0`, SHA-256 `10b13f8fd161345eb15426df670e8bc8763dc37de35961a0237b525108c7fd0d`.
- Replay: `sh lab/frontier/avrcpplayerattrs2shell/harness/run.sh` →
  `RUN_ALL_OK 30/0`; 4/4 pins; `verify_slice.py` prints `SLICE_VERBATIM` for
  both the v5.87 and fix-commit function pairs.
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
- Grades: R1/R2/R3 YES at harness scope; R4 LIMITED; R5 NO.
  `established=false`; independent witness replay owed.
- Window 242 on the inner socket is live; top tails this status, bottom runs
  `plant_view --role avrcpplayerattrs2shell`. Registered for restore; charter
  and seed wall are present.
  Panes `%490`/`%491` captured `dead=0` at 14:38Z.

**Status: STAGED at 14:3xZ. Operator admission and witness replay owed. Wake
units, routes and full-flag sync remain person-reserved. Do not create a
second window.**
