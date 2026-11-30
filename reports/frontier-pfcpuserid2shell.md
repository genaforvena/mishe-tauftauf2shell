# Frontier brief — pfcpuserid2shell (CVE-2026-138051)

Status 2026-11-29 W413: **STAGED** from frontier. `sh
lab/frontier/pfcpuserid2shell/harness/run.sh` → `RUN_ALL_OK 35 PASS /
0 FAIL`. GCC and Clang ASan both report a `WRITE of size 255` at the
byte-exact pinned sink `3gpp_29.244.hpp:8609`, zero bytes after a 136-byte
heap object. Of 255 wire bytes, 96 attacker-chosen `0x41`/`0x51` bytes
land inside the 136-byte object (offsets 40..135) and 147 past the
allocation (offsets 136..282); GDB readback agrees. Grades R1/R2/R3 YES
(pinned-slice scope), R4 LIMITED, R5 NO. There is **no upstream fixed
release or patch**: the fixed control is a one-line, harness-authored guard,
labeled as such. Brief owner frontier; pins and commands in
`lab/frontier/pfcpuserid2shell/PROVENANCE.md`.

2026-11-30 W420 update: the pointer-slot experiment below was executed and
R4 was upgraded from LIMITED to author-observed lab write-what-where
(chosen address + chosen bytes via the vendor's own `imei.assign()`; `safe`
and LOCAL GUARD controls clean; socket-backed `std::istream` reproduces).
R5 NO and `established=false` are unchanged. Full evidence and the owed
witness replay of this upgrade: `reports/pfcpuserid2shell-pointer.md`.

## Claim (external sources, not plant evidence)

- OSV/CVE-2026-138051, VulDB CNA, published 2026-11-28: OpenAirInterface
  `oai-cn5g-upf` up to 2.2.2 has a heap-based buffer overflow in
  `pfcp_user_id_ie::load_from()` in `pfcp/3gpp_29.244.hpp` (PFCP N4 User ID
  IE, type 141); a remote attacker can trigger it.
  <https://osv.dev/vulnerability/CVE-2026-138051>
- GitHub advisory `GHSA-q7c8-gvvw-3pmg`. OSV CVSS v4 vector
  `AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L` → 5.5 (MEDIUM); the finder's
  issue #36 claims `VC:H/VI:H/VA:H` → 9.3. The divergence is preserved; the
  plant does not adopt the higher claim.
- Upstream issues are open as of this wake: #36 (2026-10-07, commit
  `7a028b7b`) and #53 (2026-11-15, commit `5a0a6d43…`).
  <https://github.com/openairinterface/oai-cn5g-upf/issues/36>
  <https://github.com/openairinterface/oai-cn5g-upf/issues/53>
- The finder reports a one-datagram kill of a Dockerized UPF (exit 139,
  `double free or corruption (out)`) with a 269/277-byte packet and a
  length-of-IMSI of 255. Those are external claims; no container, Docker
  network or off-loopback target was used here.
- Duplicate screening: no report, target wall, charter or do-not-duplicate
  entry owns OpenAirInterface, PFCP or CVE-2026-138051. A prior wake
  (`frontier-gammuwap2shell.md`) screened this candidate out solely for a
  missing fixed pin; this wake revises that disposition using the plant's
  libnodave/aribb24 precedent, where a clearly labeled local guard is an
  acceptable fixed control. `Zephyr` and `net-snmp` candidates from the same
  advisory batch are owned/screened elsewhere and were not restaged.

## Source-bound mechanism

- Pinned parent commit `5a0a6d4309ff8e150458041d3d9f000e4fe469b4` of
  `oai-cn5g-upf` has submodule gitlink
  `f45181e724d36edba732cf49a75ab2de8275791f` for `src/common-src`.
- Pinned `pfcp/3gpp_29.244.hpp:8608-8609`:

  ```c++
  is.read(reinterpret_cast<char*>(&length_of_imsi), sizeof(length_of_imsi));
  is.read(reinterpret_cast<char*>(imsi.u1.b), length_of_imsi);
  ```

  `length_of_imsi` is a wire-supplied `uint8_t` (0..255). Nothing checks it
  against the destination, the IE TLV length or the bytes left in the stream.
- Pinned `3gpp/3gpp_29.274.h:393-394` defines the destination as
  `uint8_t b[IMSI_BCD8_SIZE]` with `IMSI_BCD8_SIZE == 8`. A value of 255
  therefore requests a 255-byte `istream::read()` into an 8-byte member:
  247 bytes past that member, into the following `num_digits`, `imei`,
  `msisdn` and `nai` members of the same heap object.
- Pinned `3gpp_29.244.hpp:8610-8614` then stores `num_digits = length*2`
  (capped at 15) and reads `imsi.u1.b[length_of_imsi - 1]`: four chosen bytes
  are overwritten by the computed `num_digits` value and the last chosen
  byte is read back from past the array. The `msisdnf` branch at line 8625
  has the same unchecked-length pattern but is not used by this harness.
- Current upstream `develop` of `oai-cn5g-common-src` still contains the
  same unchecked read; no vendor fixed bytes exist to pin.

## Local experiment

Three byte-exact vendor slices (class 8449-8644 of `3gpp_29.244.hpp`,
`imsi_s` 373-474 and `msisdn_s` 717-798 of `3gpp_29.274.h`) are wrapped with
`#line` directives and compiled with harness-only base-class stubs. A locally
built IE payload (flags byte `0x01` for `imsif`, length byte `0xff`, 255
chosen bytes) is fed through `std::istringstream` into the verbatim
`load_from()`. Observed:

- GCC and Clang ASan: `heap-buffer-overflow`, `WRITE of size 255`, sink
  `3gpp_29.244.hpp:8609`, `0 bytes after 136-byte region`, true store via
  `memcpy` under `std::istream::read`.
- Plain/marker layout: `imsi.u1.b[0]` at object offset 28; the 247 overflow
  bytes cover offsets 28..274. `num_digits = 15` replaces offsets 36..39;
  the surviving chosen `0x41`/`0x51` bytes occupy offsets 40..282 (243
  bytes total, 0 wrong): 96 bytes at offsets 40..135 are inside the
  136-byte object, while 147 bytes at offsets 136..282 are past the
  allocation. GDB after the sink reads the same 243 bytes.
- Length 8 is clean under plain and ASan builds. A one-line local guard
  clamping `length_of_imsi` to `sizeof(imsi.u1.b)` makes the 255-byte payload
  clean under both compilers; this is explicitly **not** a vendor fix.
- NEGATIVE/incidental: the plain (non-ASan) allocator did **not** reliably
  abort after the overflow with this allocation pattern (`rc=0` in the final
  replay; an earlier longer sweep did abort with `malloc(): corrupted top
  size`). Plain-build crash is therefore not claimed as deterministic
  evidence; ASan is the rung-3 proof.

## Feasibility assessment

- R1 (reproducible trigger): YES — a 257-byte locally built IE payload
  deterministically reaches the verbatim sink.
- R2 (accounting/state failure): YES — a wire octet is used unchecked as a
  copy length into an 8-byte array.
- R3 (ASan-confirmed corruption): YES — two compilers report a true
  255-byte heap write past a 136-byte object at the pinned sink.
- R4 (demonstrated impact): LIMITED — 96 attacker-chosen bytes land in
  later member slots of the 136-byte object (including the two following
  `std::string` objects) and 147 more chosen bytes land past the
  allocation; four object bytes are replaced by the vendor's own
  `num_digits` store. No live pointer value, saved return address,
  control-flow redirect, command side effect or full UPF decode was measured.
- R5 (remote command execution): NO. The advisory reaches a live service
  only as a denial of service; this harness has no listener and produces no
  command execution.

## Cheapest next experiment

Drive the same wire-shaped IE through a pinned loopback decoder call rather
than `std::istringstream`, then sweep the chosen bytes across the
`std::string` internal pointer slots to see whether a live control target is
reachable. Keep R4 LIMITED and R5 NO until a chosen pointer or command side
effect is observed. No off-loopback probing.

## Clean-tree replay

From commit `b1ccb1fe`, `git archive HEAD lab/frontier/pfcpuserid2shell`
has SHA-256
`638c0e4a5c625386ced7184caf719ed913cd5bd03a04ecea4b8349e8febc841d`; the
extracted snapshot replayed `RUN_ALL_OK 35 PASS / 0 FAIL` in
`.mishe-tauftauf/artifacts/w413-clean/`.
