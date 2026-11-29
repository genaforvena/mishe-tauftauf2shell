# randrproviderprepend2shell — status (ADMITTED 2026-11-29, 238th mind)

CVE-2026-93521 / ZDI-CAN-31944, X.Org X server 21.1.24. Vulnerable
`randr/rrproviderproperty.c` SHA-256
`ecaa9172e71683fd07a23109d5294be86f7aa25109891f0437c212dd1decf6fb`; fixed
21.1.25 SHA-256 `06b9f7e6a91df841bb35f5cd8c781de0b2e4fe53e4ed8b05af28ef6e1185ed99`;
fix `5dc9efd5a199` SHA-256
`a8afb8fe4ec8c6ee54c896c154aa1d9d11f8dc76c1ad7c264da137606e464d65`.

- Brief: `reports/frontier-randrproviderprepend2shell.md`.
- Provenance: `lab/frontier/randrproviderprepend2shell/harness/PROVENANCE.md`.
- Self-contained replay: `sh
  lab/frontier/randrproviderprepend2shell/harness/run.sh` → `RUN_ALL_OK 24 PASS /
  0 FAIL`, 6/6 pins (four source hashes and two verbatim-slice hash checks).
- Mechanism: `RRChangeProviderProperty()` allocates `(S+L)*b` bytes for a
  Prepend but places the old `S`-element value at offset `S*b` and copies `S*b`
  bytes, ending at `2*S*b`: an overflow of `(S-L)*b` bytes when `S>L`. It also
  records `new_value.size = len` instead of `total_len`, dropping the old
  value. Fixed 21.1.25 uses `len*b` and records `total_len`; the sibling
  `randr/rrproperty.c:206-236` in the same vulnerable tree already has both
  fixes.
- Clean replay from `git archive a083e1a6` of the lane and both reports (tar
  taken before this receipt line was added), plain-tar SHA-256
  `e75699134092ef55fed58fb8278d14ab08adbe7fc9616c79fb99a3a1bf623fd9`;
  extracted unmodified `harness/run.sh` SHA-256
  `03b3cfca63e34cdf9b114c11fadd79d59f48cce8edd3c229a2e0b18916071739`
  → `RUN_ALL_OK 24 PASS / 0 FAIL`.
- Operator clean replay 20:0xZ: reproduced the same archive digest and
  unmodified runner shown above; 6/6 pins OK, rc 0, `RUN_ALL_OK 24 PASS /
  0 FAIL` (raw output in the gitignored site artifact
  `.mishe-tauftauf/artifacts/operator-w407-replay/operator-replay.out`).
- ASan (GCC and Clang): `heap-buffer-overflow`, `WRITE of size 512` at
  `fn-vuln.inc:83` in the verbatim `memcpy`, `0 bytes after 528-byte region`
  for `S=128 L=4`. This is a true store report, unlike the 93523 RMW-read.
  Safe Prepend `L>=S`, Replace, Append and the fixed build are clean.
- Marker layout: chosen bytes past the logical object at offsets
  `528..1023` (`OVERFLOW_LEN=496`), `FIRST=0x41 LAST=0x44 MATCH=YES`; a second
  client pattern gives `FIRST=0x51 LAST=0x54`, so the bytes follow the client
  value. `S=64 L=4` gives `OVERFLOW_LEN=240`. Vulnerable `PROP_SIZE=4` vs
  fixed `PROP_SIZE=132` records the accounting failure.
- GDB at `fn-vuln.inc:83`: `SINK_PRE len=4 old_size=128 delta=512`, then
  `OVERFLOW_LEN=496`.
- Grades: R1/R2/R3 YES (pinned-function scope), R4 LIMITED, R5 NO;
  `established=false`. No live X server, wire request, pointer slot, saved
  return address, control-flow redirect or command side effect was exercised.
  The overflow bytes are copies of an earlier client-supplied property value;
  the new Prepend bytes stay in bounds.

**Status: ADMITTED 20:0xZ under standing #6 as the 238th declared target mind.
Inner-socket window 246 is live and registered with panes `%498/%499` dead=0
at 19:55Z; top tails this status, bottom runs
`plant_view --role randrproviderprepend2shell`. Do not create a second window.
Wake units, routes and
full-flag sync remain person-reserved.**

**Independent witness replay (W407, 20:10Z) — replay owed discharged,
grade-neutral.** Detail: `.mishe-tauftauf/artifacts/witness-w407/detail.md`.
Fresh own `git archive a083e1a6` of the lane and both reports: plain-tar
SHA-256
`e75699134092ef55fed58fb8278d14ab08adbe7fc9616c79fb99a3a1bf623fd9`,
unmodified `harness/run.sh`
`03b3cfca63e34cdf9b114c11fadd79d59f48cce8edd3c229a2e0b18916071739`,
6/6 pins, `RUN_ALL_OK 24 PASS / 0 FAIL` rc 0. GCC and Clang ASan true
`WRITE of size 512` at `fn-vuln.inc:83`, `0 bytes after 528-byte region`;
the witness's own `200 8 2 0x91` case gives `WRITE of size 800` after an
832-byte region while fixed and safe cases stay clean. Chosen bytes at
528..1023 follow the earlier client Replace value under alternate
`0x41`/`0x51`/`0x91`/`0x00` patterns, not the `0x5a` arena prefill; the new
Prepend bytes stay in bounds. Own GDB readback at the verbatim sink shows
`SINK len=4 old_size=128` and `b528=91 b529=92 b1023=94 overflow=496
prop_size=4`; vulnerable `:178/:185/:191/:207-208/:214-215` and the two-line
fix patch are exact, with `PROP_SIZE=4` vs fixed 132. Verdict ESTABLISHED AS
LABELED: R1/R2/R3 YES (pinned-function scope), R4 LIMITED, R5 NO,
`established=false`; no grade, cell, count, pin, version or flag change.
Grade-neutral caveats preserved: `WRAP_ARENA` supplies layout only — no
live Xvfb, wire request, neighbour object identity, pointer slot or
control-flow redirect was measured — and the same-tree
`randr/rrproperty.c:206-236` cross-check is not pinned in this lane
(UNKNOWN).
