# PROVENANCE — CVE-2026-93521 pinned-function harness

All fetches were read-only provisioning on 2026-11-29. No external host was
probed; no X server was started. The harness exercises an isolated verbatim
slice of the server function, not a live X client path.

## Pinned sources

| file | origin | SHA-256 |
|---|---|---|
| `../src/pinned/rrproviderproperty-21.1.24.c` | xorg-server 21.1.24 `randr/rrproviderproperty.c`, from the 21.1.24 tarball SHA-256 `1a4eb36c…ac55f3f5ce3984af` reused from `xipassiveungrab2shell/src/pinned/` | `ecaa9172e71683fd07a23109d5294be86f7aa25109891f0437c212dd1decf6fb` |
| `../src/pinned/rrproviderproperty-21.1.25.c` | `https://gitlab.freedesktop.org/xorg/xserver/-/raw/xorg-server-21.1.25/randr/rrproviderproperty.c` | `06b9f7e6a91df841bb35f5cd8c781de0b2e4fe53e4ed8b05af28ef6e1185ed99` |
| `../src/pinned/5dc9efd5a199.patch` | `https://gitlab.freedesktop.org/xorg/xserver/-/commit/5dc9efd5a199.patch` | `a8afb8fe4ec8c6ee54c896c154aa1d9d11f8dc76c1ad7c264da137606e464d65` |
| `../src/pinned/randrstr-21.1.24.h` | 21.1.24 `randr/randrstr.h` (struct layouts, lines 94-110) | `7985ceec72963a7128a79c7cc200f9b021070e68ba7e2574a74ed81ef9420b5d` |

Advisory: <https://lists.x.org/archives/xorg-announce/2026-October/003747.html>
(CVE-2026-93521, ZDI-CAN-31944, fixed in 21.1.25 / Xwayland 24.1.14).

## Verbatim slices

- `fn-vuln.inc:4-$` is byte-identical to `rrproviderproperty-21.1.24.c:135-253`
  (verified by SHA-256 of the sliced ranges in `run.sh`). The two faults are
  `:191` `new_value.size = len` (should be `total_len`) and `:207-208`
  `old_data = new_value.data + prop_value->size * size_in_bytes` (should use
  `len`). The overflowing store is `fn-vuln.inc:82-83`, the verbatim
  `memcpy(old_data, prop_value->data, prop_value->size * size_in_bytes)`.
- `fn-fixed.inc:3-$` is byte-identical to `rrproviderproperty-21.1.25.c:135-253`
  and compiles the fixed lines `new_value.size = total_len` and
  `old_data = ... + len * size_in_bytes`.
- Source-bound cross-check in the *same vulnerable tree*:
  `randr/rrproperty.c:206-236` (output-property path) already has both fixes
  (`xallocarray`, `new_value.size = total_len`, `old_data = data + len * b`).
  The provider path is the un-backported copy.

## Scaffold (not server source)

`driver.c` supplies: `RRPropertyValueRec`/`RRPropertyRec` layouts copied
field-for-field from `randrstr-21.1.24.h:94-110`; `MAXINT` from pinned
`include/misc.h:169` (`INT_MAX`); X11 protocol mode values
`PropModeReplace=0`, `PropModeAppend=1`, `PropModePrepend=2`; error constants;
and local stubs for `RRQueryProviderProperty`, `RRCreateProviderProperty`,
`RRDestroyProviderProperty`, `RRDeliverPropertyEvent`, `rrGetScrPriv` and the
event struct. No stub participates in the pointer or length arithmetic. The
provider, the old property data and the new request data are built by the
scaffold; the chosen bytes model an authenticated client's first Replace
request followed by a Prepend request.

`WRAP_ARENA` builds replace `malloc`/`free` with `--wrap` so bytes past the
logical allocation are observable in a prefilled arena. The sink arithmetic
and both `memcpy` calls are unchanged; this is a layout experiment.

## Build and replay

```sh
cd lab/frontier/randrproviderprepend2shell/harness
sh run.sh
```

Observed 2026-11-29 W407: `RUN_ALL_OK 24 PASS / 0 FAIL` (6 pins including two
verbatim-slice hash checks, 6 builds, 7 marker cases, 4 ASan/fixed cases, 1
GDB case). Artifacts are in `harness/evidence/`.

## Evidence limits

- The glitch is exercised in an isolated function harness, not a running X
  server or a wire request. R4 is therefore LIMITED: chosen bytes at chosen
  heap offsets in a controlled layout, no control-flow or pointer slot shown.
- ASan reports a real `WRITE` (the second `memcpy`), unlike the sibling
  93523 bit-clear which was reported as an RMW read.
- The chosen bytes past the object are copies of a prior client-supplied
  property value; the request's *new* bytes are written in bounds. No claim is
  made about default heap contents or reachable allocation neighbours.
- `sendevent` is false in all cases, so the notify-event stub is inert.
