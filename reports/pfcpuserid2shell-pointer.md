# pfcpuserid2shell — pointer-slot write-what-where (2026-11-30 W420)

Author-observed result on the byte-exact vendor slice. This report upgrades
R4 from LIMITED to demonstrated write-what-where **in the lab harness**;
R5 remains NO and `established=false`. Independent witness replay of this
specific upgrade is owed — the earlier W414 replay established only the
LIMITED grade.

## Question

The staged harness showed 243 chosen bytes surviving past the `imsi.u1.b[8]`
read, including 96 bytes inside the 136-byte object and two `std::string`
members (`imei` at object offset 48, `nai` at 104). Are the `std::string`
internal pointer slots reachable AND dereferenced by the vendor's own code,
giving a live pointer primitive rather than only data overwrite?

## Method

`lab/frontier/pfcpuserid2shell/pointer/run-pointer.sh` regenerates the same
byte-exact slices as `harness/run.sh` (vendor slice SHA
`60c00cc7…c9e3fb6fc1b`; fixed slice SHA `dd8af50d…26fe3`), builds a plain
`-no-pie` GCC 13.3 driver against the active vulnerable slice and a second
driver against the one-line LOCAL GUARD slice, and runs:

- `layout` — exact object/member offsets and harness target addresses.
- `ww` — flags `imsif|imeif` (`0x03`), `length_of_imsi=255`; chosen bytes
  at body indices 20..27 set `imei`'s data pointer to harness target A,
  indices 36..43 set its capacity word to `0x1000` (even => long-string
  representation, large enough to skip realloc). Then `length_of_imei=8`
  and marker `"ABCDEFGH"` follow on the wire, so the vendor's own
  `imei.assign(e, 8)` dereferences the overwritten pointer.
- `ww-b` — same with target B and marker `"01234567"`.
- `safe` — length 8, same flags/marker, vulnerable slice (negative control).
- `fixed-ww` — the 255-byte payload against the LOCAL GUARD slice.
- `loop` — identical to `ww` but the wire bytes are fed through a
  socket-backed `std::istream` (`AF_UNIX` `socketpair`, loopback only).
- `ww-raw` — normal process teardown, recorded separately.

## Observed layout

`sizeof(pfcp_user_id_ie)=136`; `u1.b` offset 24, `imsi.u1.b[0]` offset 28,
`imsi.num_digits` 36, `imei` 48 (size 56, capacity 64), `nai` 104.
The 255-byte read covers object offsets 28..282, so both `std::string`
objects and their internal words are inside the written window.

## Observed results (`sh run-pointer.sh`)

| mode | target | marker lands at target | `WW_CHOSEN` | RC |
| --- | --- | --- | --- | --- |
| `ww` | A `0x406180` | `41 42 43 44 45 46 47 48` | 8/8 | 0 |
| `ww-b` | B `0x4061c0` | `30 31 32 33 34 35 36 37` | 8/8 | 0 |
| `safe` | A | all zero | 0/8 | 0 |
| `fixed-ww` | A | all zero (length clamped to 8) | 0/8 | 0 |
| `loop` | A | `41 42 43 44 45 46 47 48` | 8/8 | 0 |
| `ww-raw` | A | same as `ww`, then `munmap_chunk(): invalid pointer` / `Aborted` | 8/8 | 134 |

`imei.capacity` reads back as 4096 in every 255-byte case and 15 (SSO) in
`safe`; in `fixed-ww` the guard clamps the length to 8 and the untouched
SSO buffer reads `0x5a` (capacity 90). The two positive runs use different
target addresses and different markers, so both the destination address and
the written bytes are wire-chosen, not a fixed side effect. The `loop` run
rules out an `istringstream`-specific artifact.

The `ww-raw` abort is a NEGATIVE/incidental observation: the deliberate
147-byte write past the 136-byte object also smashes adjacent allocator
metadata, so ordinary teardown aborts. The positive runs skip teardown with
`_exit(0)` after printing evidence; this is labeled, not hidden.

## Real-UPF wire-to-sink call chain (source-level, pinned, W421)

Read-only provisioning at the two pinned affected commits (no live process,
no external probe, no N4 listener started). Full files and SHA-256 receipts
are in gitignored `.mishe-tauftauf/artifacts/pfcp-w421/`; pinned source files:

| pinned file | SHA-256 | link in chain |
| --- | --- | --- |
| `oai-cn5g-upf@5a0a6d43…:src/pfcp/pfcp.cpp` | `982c40869fcbe7144c80e8da12cab2199371c19dc13df96c28e6e192017ea310` | `:21` binds `udp_s_8805(ip_address, port_num)`; `:36` `udp_s_8805.start_receive(this, …)` (default port 8805 at `pfcp.hpp:24`) |
| `oai-cn5g-upf@5a0a6d43…:src/udp/udp.cpp` | `b1dae795a5dd076d2613f59c2630a2ff832065e1b690fa4d99b336549a378b62` | `:140-141` `app_->handle_receive(iovecs[i].iov_base, msgs[i].msg_len, …)` hands the raw UDP payload upward |
| `oai-cn5g-upf@5a0a6d43…:src/upf_app/app/upf_n4.cpp` | `5cbd8e18ca65673d93bb13ec44cec3d30352da316e7d3c1548d20b197fe2b8c7` | `:684-699` `upf_n4::handle_receive`; `:689-690` `std::istringstream iss(binary)` + `pubsetbuf(recv_buffer, bytes_transferred)`; `:694` `msg.load_from(iss)` |
| `oai-cn5g-common-src@f45181e7…:pfcp/3gpp_29.244.cpp` | `416533d357b98da8bfaf6cebe918833c484f75428b4d5a1d5e6d3103fa68dede` | `:28` `pfcp_ie::new_pfcp_ie_from_stream`; `:820-824` `case PFCP_IE_USER_ID` → `new pfcp_user_id_ie(tlv)` → `ie->load_from(is)` |
| `src/pinned/3gpp_29.244.hpp` (already vendored, `11ef5874…`) | see `PROVENANCE.md` | `:480` `pfcp_msg::load_from`; `:490` factory call in IE loop; `:8609` the unchecked `imsi.u1.b` read |

So the W413 falsifiable next step ("drive the same IE payload through a
pinned loopback decoder call") is closed at source level: the real N4 decoder
uses the same `std::istringstream` shape as the harness `loop` mode, and IE
type 141 reaches the sink. The `ies_length != check_msg_length` check at
`3gpp_29.244.hpp:499-505` runs *after* the IE's `load_from`, so it does not
gate the write. This is still source-level reachability: no real UPF was
built, no listener bound, and the object layout / target address in a live
build remain UNKNOWN; R5 is unchanged.

A related boundary: this host's GCC 13.3 defaults to PIE (a throwaway probe
compiles to `ELF ... pie executable`), and the pinned parent tree sets no
`-no-pie` / `POSITION_INDEPENDENT_CODE` override. A default live UPF build
would therefore randomize the harness-style fixed BSS target, so the R4
primitive is not directly reusable at that address without a leak or a
relative-write route. This is an inference from build configuration; no
live build or live address was measured this wake.

## Grades and conditions

- R1/R2/R3 unchanged: YES at byte-exact-pinned-slice scope.
- **R4: YES (author-observed, lab harness)** — chosen address plus chosen
  bytes written by the vendor's own post-read `std::string` assignment;
  negative (`safe`) and local-guard controls do not write. Conditions:
  crafted flags `0x03`; `-no-pie` build with a fixed harness BSS target;
  harness object layout (the real UPF *source* chain is pinned above, but a
  live build's object layout and target address are UNKNOWN); no command
  execution; teardown crashes on the smashed heap.
  Pending independent witness replay before this grade is ESTABLISHED.
- R5: NO — no live UPF process, no N4 listener, no command side effect, no
  ASLR-resistant address (a live PIE target would need an address leak).
  `established=false` is unchanged.

## Reproduction

```
sh lab/frontier/pfcpuserid2shell/pointer/run-pointer.sh
```

Built files: `pointer/driver-ptr.cpp` SHA-256
`1fdd0444cbd39dccfad2a0b580c3e08a153d4a925abcd42ee74f119985887e8b`;
script pins the vendor slices and driver at replay time. Outputs:
`pointer/evidence/{layout,ww,ww-b,safe,ww-raw,fixed-ww,loop}.out` and
`pointer/evidence/pointer-run.log`. No network listener and no external
probe: the only socket is an `AF_UNIX` pair inside the lab process.
