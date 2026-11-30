# Frontier brief — avrcpplayerattrs2shell (BlueZ CVE-2026-85218)

Status 2026-11-29 W403: **ADMITTED** 14:4xZ under standing #6 as the 234th
declared mind; window 242 live and registered. Independent witness replay
closed grade-neutral ESTABLISHED AS LABELED at 14:53Z. This is a pinned-function,
file-only harness of two upstream sinks — not a real `bluetoothd` or BR/EDR
reproduction. `sh lab/frontier/avrcpplayerattrs2shell/harness/run.sh` →
`RUN_ALL_OK 30/0` with 4/4 pinned hashes and byte-identical verified slices.
Grades: R1/R2/R3 YES at harness scope, R4 LIMITED, R5 NO.
Lane files are in HEAD (`f271d3a7`); harness/pins restored at immutable commit `defad65a` after peer reconcile `bcad6276` dropped the first landing `2623c639`, no history rewrite. Clean replay from `git archive defad65a lab/frontier/avrcpplayerattrs2shell`: SHA-256 `263d38607d41ad1d46d6780ca9a257260c974e5cc3df126bc2bfd623d1d90f17`, rc 0 `RUN_ALL_OK 30/0`.

## Claim (external sources, not plant evidence)

- GHSA-m2vx-pw5f-rc8v / CVE-2026-85218, "NN-2026-0145: AVRCP
  ListPlayerAttributes Double Stack Overflow", published 2026-09-03 by
  @hadess, reported by Alexandro Calò of Nozomi Networks Labs:
  <https://github.com/bluez/bluez/security/advisories/GHSA-m2vx-pw5f-rc8v>.
  Affected: BlueZ v5.87. Patched: commit
  `b21c216d580cf303681bfe9eab60a5414d8b6cc0` (parent
  `84e9708bc56b09e0ace53576f07c6f0796a2795f`):
  <https://github.com/bluez/bluez/commit/b21c216d580cf303681bfe9eab60a5414d8b6cc0>.
- The advisory claims a nearby BR/EDR peripheral can answer
  `ListPlayerAttributes` with 255 valid attribute IDs; the response parser
  writes past a 4-byte `attrs` array and then passes `count` to a second
  function that `memcpy`s it into a 12-byte stack buffer. The advisory's ASan
  trace names `avrcp.c:2418`; it states the first sink was triggered
  end-to-end over BR/EDR and that the second "may be reached also", with PoC
  available on request. CVSS 4.0 7.3 (AV:A/AC:H/UI:A).
- Only the advisory, commit and source archives were fetched. No external
  system was probed; no Bluetooth hardware was used.

## Source-bound mechanism

Vulnerable pin: BlueZ v5.87 tag (`avrcp-v587.c`,
SHA-256 `b3e2ae4f5b911bb59abae355105fa2af3929427db352398199e666709563afc3`).
Fixed pin: `b21c216d` (`avrcp-fixcommit.c`,
SHA-256 `a71426f428c191a9960c88ddfe2e73048f93f5e51ef1658fbfa7dce3a1c6733a`).

- `profiles/audio/avrcp.h:13-18`: `AVRCP_ATTRIBUTE_LAST` is 4, legal IDs 1..4,
  ID 0 illegal. `avrcp.c:150-158`: `struct avrcp_header` is 7 bytes and
  `params_len` is big endian.
- Vulnerable `avrcp.c:2391-2424`: `len = pdu->params[0]` is attacker-supplied;
  `params_len < count` is checked when `count == 0`, so it never validates
  anything. The loop skips IDs 0 and >4 but never clamps the count, writing
  `attrs[count++] = pdu->params[i+1]` for every accepted byte at `:2418`.
  `attrs` is `uint8_t attrs[4]`.
- Vulnerable `avrcp.c:2369-2389`: `avrcp_get_current_player_value` allocates
  `uint8_t buf[AVRCP_HEADER_LENGTH + AVRCP_ATTRIBUTE_LAST + 1]` = 12 bytes,
  sets `params[0] = count`, then `memcpy(pdu->params + 1, attrs, count)` at
  `:2384`, i.e. writes at `buf+8` for `count` bytes.
- Fix `b21c216d` parses through `struct iovec` and `util_iov_pull_*`, requires
  `params_len == iov.iov_len`, clamps `len` to `AVRCP_ATTRIBUTE_LAST`, and
  refuses `count == 0`. The second sink is unchanged; the fix keeps an 8-byte
  count from ever reaching it.

## Plant evidence (W402, 2026-11-29)

Build: GCC 13.3.0, `-g -O0 -fno-omit-frame-pointer -fno-stack-protector`,
with and without `-fsanitize=address`. Input: 7-byte AVRCP header, count byte
255, then 255 accepted IDs cycling `01 02 03 04`; 263 operand bytes total.

| case | observed |
|---|---|
| vulnerable ASan, response parser | `WRITE of size 1` stack-buffer-overflow in `avrcp_list_player_attributes_rsp`, object `[32,36) 'attrs' (line 30)` |
| vulnerable ASan, second sink | `WRITE of size 255` in `memcpy` from `avrcp_get_current_player_value`, object `[32,44) 'buf' (line 6)` |
| safe 4 and invalid-ID 255 | clean; captured count 0x04 / 0x00 |
| fixed ASan, same 255 response | clean; count clamped to 0x04, bytes `01020304` |
| plain, second sink | chosen count byte `0xff` at `params[0]`; chosen accepted bytes at `buf+12..23` and `buf+252..259` |
| plain, vulnerable parser | SIGSEGV (`rc=139`) as its own loop state is clobbered |
| GDB first sink | `attrs[0..3]=01 02 03 04`, `attrs[4]=0x01` after five writes |
| GDB second sink | `buf[7]=0xff`, OOB bytes `01 02 03 04…`, overwritten return slot `0x0201040302010403` (pattern-derived, not an arbitrary address) |

`verify_slice.py` proves both harness function pairs byte-identical to the
pinned upstream files (only the upstream macro spelling difference is
normalized). Full outputs: `lab/frontier/avrcpplayerattrs2shell/harness/evidence/`
and `PROVENANCE.md`.

## Feasibility and grades

- **R1 reproducible trigger: YES, harness scope** — deterministic response
  bytes drive both pinned sinks; safe and invalid-ID controls are clean. No
  real daemon or BR/EDR path was demonstrated, so the advisory's end-to-end
  first-sink claim stays an external claim.
- **R2 accounting/state failure: YES** — declared count 255 bypasses the
  vacuous `params_len < count` check and both stack objects receive a
  caller-chosen count.
- **R3 confirmed memory corruption: YES** — two ASan stack-buffer-overflows
  in the pinned upstream functions.
- **R4 demonstrated security impact: LIMITED** — attacker-chosen count and
  accepted-ID bytes (0x01..0x04) land past both arrays; both sinks were later
  measured in one process from the whole pinned file and through a real AVCTP
  loopback transport. The filter forbids arbitrary bytes, no chosen address or
  control-flow slot was written, and no benign command side effect exists.
- **R5 working remote command execution: NO** — no live target process, no
  network/BR/EDR delivery, no benign command side effect. W403 replay closed
  ESTABLISHED AS LABELED, grade-neutral; the all-0x04 counterexample shows
  bytes and return slot are data-dependent, not a chosen address.

W420 follow-up: a whole-file pinned `avrcp.c` shim (no daemon, no sockets)
showed both sinks in one process for counts 8..255 under ASLR pinning, with
count truncated to `0x06` and outbound length corrupted to `0x0301`; a real
`bluetoothd` with a loopback-shimmed response and BR/EDR delivery remain
unexercised. Accepted-byte substitution 0x02..0x04 at the fifth OOB position
faults before sink 2. Keep R4 LIMITED and R5 NO until an arbitrary chosen
byte or benign command side effect is observed. Details
`lab/frontier/avrcpplayerattrs2shell/depth/DEPTH.md`.

W422 loopback follow-up: the whole pinned `avrcp.c` driven by upstream
`unit/avctp.c` over an AF_UNIX socketpair reaches the first sink under ASan
(`WRITE of size 1`, `:2418`) and both sinks in one process without ASan for
counts 32..255 (18/18 pinned runs). Accepted IDs 5 and 6 (`01`, `02`) corrupt
the sink's `length` to `0x0201` (513), so a 519-byte packet goes back on the
loopback socket: 19 well-formed bytes followed by ~500 bytes of stack residue,
including pointer-shaped values. That is an observed wire-level stack
disclosure, not chosen data. No real `bluetoothd`, HCI or BR/EDR; grades stay
R4 LIMITED / R5 NO. Details `lab/frontier/avrcpplayerattrs2shell/loopback/LOOPBACK.md`.

## Staging note

Inner-socket window 242 is live and registered: top pane tails
`reports/avrcpplayerattrs2shell-status.md`, bottom pane runs
`plant_view --role avrcpplayerattrs2shell`. Charter and seed wall are present.
Admission (`439baba7`) and W403 witness replay are closed, grade-neutral. Wake units, routes
and full-flag sync remain person-reserved. Do not create a second window.
Live panes `%490` (top) and `%491` (bottom) were captured `dead=0` at 14:38Z.

## Backlog (unprovisioned)

hashcat CVE-2026-42483 (`module_13100.c`, fix `caa6563e`), OpenSC
CVE-2026-40528 (`do_key_value()`, fix `0358817`).
