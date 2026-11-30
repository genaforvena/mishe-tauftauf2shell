# avrcpplayerattrs2shell — provenance and evidence

## Provisioning (read-only public sources)

- Advisory: GHSA-m2vx-pw5f-rc8v / CVE-2026-85218, BlueZ v5.87,
  <https://github.com/bluez/bluez/security/advisories/GHSA-m2vx-pw5f-rc8v>.
  Published 2026-09-03 by @hadess, reported by Alexandro Calò (Nozomi).
- Fix: commit `b21c216d580cf303681bfe9eab60a5414d8b6cc0`, parent
  `84e9708bc56b09e0ace53576f07c6f0796a2795f`,
  <https://github.com/bluez/bluez/commit/b21c216d580cf303681bfe9eab60a5414d8b6cc0>.
  The patch changes only `profiles/audio/avrcp.c` and closes
  GHSA-m2vx-pw5f-rc8v.
- Vulnerable v5.87 tag archive
  <https://codeload.github.com/bluez/bluez/tar.gz/refs/tags/5.87>,
  SHA-256 `f53d2eff3e94829aeec23651deac6e3034f4314338f3321866b36007748d0a3f`
  (local cache only; not committed).

Committed pinned files and SHA-256 (also in `../src/PINS.sha256`):

| file | SHA-256 | role |
|---|---|---|
| `../src/avrcp-v587.c` | `b3e2ae4f5b911bb59abae355105fa2af3929427db352398199e666709563afc3` | v5.87 tag `profiles/audio/avrcp.c`, vulnerable slice |
| `../src/avrcp-parent.c` | `26afcbfe3b0dd8c5ba888b2b3199721036c7744858a5cbbaee452b7d7b55d6b5` | fix parent, confirms same vulnerable loop |
| `../src/avrcp-fixcommit.c` | `a71426f428c191a9960c88ddfe2e73048f93f5e51ef1658fbfa7dce3a1c6733a` | fixed slice |
| `../src/fix-b21c216d.patch` | `e845a31ae037a84189711f511f7915653455eaee36b22422110af6b14ce89b74` | upstream fix diff |

No external host was contacted except these source/advisory reads. No
Bluetooth hardware, no BR/EDR, no sockets and no daemon were used locally.

## Harness construction

- `slice_vuln.inc` is the pair of functions verbatim from the v5.87 tag
  (`avrcp_get_current_player_value` at `avrcp.c:2369-2389`,
  `avrcp_list_player_attributes_rsp` at `avrcp.c:2391-2424`).
  `slice_fixed.inc` is the same pair from commit `b21c216d`. `verify_slice.py`
  extracts both function pairs from the committed source files and compares
  them byte for byte; the only normalization is the macro spelling
  `AVRCP_ATTRIBUTE_ILEGAL` (v5.87) → `AVRCP_ATTRIBUTE_ILLEGAL` (fix tree).
  Result: `SLICE_VERBATIM VULN-v5.87 bytes=1547` and
  `SLICE_VERBATIM FIXED-b21c216d bytes=1812`.
- `util_iov.inc` copies `util_iov_pull`, `util_iov_pull_mem` and
  `util_iov_pull_u8` verbatim from v5.87 `src/shared/util.c:555-577,675-685`.
- `driver.c` is local shim only: it builds the peer response as a 7-byte AVRCP
  header (`params_len = 1 + N`, big endian), one count byte `N`, then `N`
  attribute bytes cycling 0x01, 0x02, 0x03, 0x04. Each of those IDs passes the
  upstream filter. The shim `avctp_send_vendordep_req` copies the outbound
  request into a global capture buffer so bytes at offsets ≥ 12 are observable
  after the 12-byte stack `buf` is overrun. All other helpers are constants and
  byte-order stubs taken from the pinned headers.
- Builds: GCC 13.3.0, `-g -O0 -fno-omit-frame-pointer -fno-stack-protector`;
  ASan variants add `-fsanitize=address`. SSP is disabled deliberately so the
  sanitizer/GDB sees the upstream writes rather than a canary abort.

## Observed evidence (2026-11-29 W402)

| case | observation (`evidence/`) |
|---|---|
| `asan-vuln rsp 255` | `AddressSanitizer: stack-buffer-overflow`, `WRITE of size 1` in `avrcp_list_player_attributes_rsp` at `slice_vuln.inc:52` (= pinned `avrcp.c:2418`); frame object `[32,36) 'attrs' (line 30)` (= `uint8_t attrs[4]`) |
| `asan-vuln sink2` | `WRITE of size 255` in `memcpy` called from `avrcp_get_current_player_value` at `slice_vuln.inc:18` (= pinned `avrcp.c:2384`); object `[32,44) 'buf' (line 6)` (= 12 bytes) |
| `asan-vuln safe rsp 4` | clean; `CAPTURED len=12 params0=0x04`, bytes `01020304` |
| `asan-vuln invalid 255` | clean; 0x05 bytes filtered, `CAPTURED_COUNT_BYTE=0x00` |
| `asan-fixed rsp 255` | clean; parser clamps `len` to 4: `CAPTURED_COUNT_BYTE=0x04`, bytes `01020304` |
| `plain-vuln sink2` | `params0=0xff`, `params1_4=01020304`, `oob_12_19=0102030401020304`, `oob_260_263=01020304`; W403 independent replay observed `rc=139` (overwritten return slot), capture before the fault |
| `plain-vuln rsp 255` | `rc=139` (SIGSEGV) once the loop's own frame state is clobbered |
| `plain-fixed rsp 255` | `CAPTURED_COUNT_BYTE=0x04`, clean |
| GDB first sink | breakpoint after five writes: `attrs[0..3]=01 02 03 04`, `attrs[4]=0x01` (first chosen byte past the 4-byte array), `count=5` |
| GDB second sink | breakpoint at send: `buf[7]=0xff` (chosen count), `buf[12..23]=01 02 03 04 01 02 03 04 01 02 03 04`, `buf[252..259]=01 02 03 04 01 02 03 04`; backtrace frame #2 return slot `0x0201040302010403`, pattern-derived, not an arbitrary pointer |

`sh run.sh` → `RUN_ALL_OK 30/0`; binaries, hashes and all case outputs are in
`evidence/`.

## Limits and negatives (preserved)

- The patch does not apply cleanly to the v5.87 tag text as downloaded: the
  fix commit's tree spells the macro `AVRCP_ATTRIBUTE_ILLEGAL`, v5.87 spells it
  `AVRCP_ATTRIBUTE_ILEGAL`. The fixed slice is therefore taken from the fix
  commit itself, not produced by applying the patch to the v5.87 file. This is
  a spelling difference, not a semantic difference in either sink.
- No real `bluetoothd`, no real BR/EDR AVRCP exchange and no loopback socket
  were used. R1/R3 are established at the pinned-function/harness level only;
  the advisory's end-to-end BR/EDR first-sink claim remains an external claim
  not reproduced here.
- The plain first-loop build faults before `count` reaches 255 because the
  overflow corrupts its own loop state (GDB: `count=5` with `attrs[4]=0x01`,
  later SIGSEGV at the filter read). Consequently the two sinks were exercised
  separately: the first by the parser loop, the second by a direct call with
  the same 255-byte accepted-attribute sequence the loop would produce in a
  build that survives it. No single plain build reached the second sink from
  the wire response.
- Accepted attribute bytes are constrained to 0x01..0x04 by the upstream
  filter; the chosen write bytes are not arbitrary. The attacker also chooses
  the count (0xff here) which is written as `params[0]`. The overwritten
  return slot observed under GDB is a repetition of accepted bytes, not a
  controlled address. R4 is therefore LIMITED; R5 NO.

## W420 depth experiment (separate from the immutable harness lane)

`../depth/run.sh` compiles the whole pinned `avrcp-v587.c` with local stubs
and a capture `avctp_send_vendordep_req`, then sweeps response counts with
`setarch -R` and dumps GDB frames. Outputs are in `../depth/evidence/`.
Observed: count 4 clean (`len=12`, `params0=0x04`); count 5 count byte 0x00;
counts 8/16/32/64/96/128/255 reach both sinks in one process with captured
count 0x06, `params_len=7` and outbound length 769 (`0x0301`), 21/21 ASLR-
pinned runs. Without ASLR pinning, 10 direct runs at 128 reached sink 2 in
3 and faulted in 7; at 255, 2 reached and 8 faulted — stack-layout dependent,
not a stable oracle. GDB: parser `attrs=…e0a4`, `&i=attrs+20`,
`&count=attrs+26`, `&len=attrs+27`; sink `&length=buf+12`. Patching the
fifth accepted ID to 0x02/0x03/0x04 faults before sink 2, so no chosen
length. No real `bluetoothd`, sockets, BR/EDR or external system; grades
unchanged (R4 LIMITED, R5 NO).
