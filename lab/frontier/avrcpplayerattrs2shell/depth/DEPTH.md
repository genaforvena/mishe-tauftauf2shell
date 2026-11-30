# Depth experiment — in-process reach to the second sink

2026-11-30 W420. Follows operator #7705 and witness #7712: determine whether
a `ListPlayerAttributes` reply reaches `avrcp_get_current_player_value` in the
same process, and whether an accepted byte (1..4) can control a consumed
adjacent field. No grade, rung or established flag changes here.

## What was built

`fullfile-driver.c` includes the **whole pinned v5.87 `avrcp.c` verbatim**
(`../src/avrcp-v587.c`, SHA-256 pinned in `../src/PINS.sha256`). Only the peer
response builder and the AVCTP send capture are local. `make-stubs.sh` emits
no-op definitions for unrelated BlueZ-internal symbols; GLib/libc remain real.
No sockets, no HCI/BR-EDR, no D-Bus, no `bluetoothd` process. The existing
immutable harness under `../harness` is not modified; `run.sh` compiles its
verbatim `driver.c` afresh for the comparison sweep.

`sh run.sh` → evidence in `evidence/`: `sweep.out`, `frames.out`,
`chosen.out`, `chosen-ID-{1,2,3,4}.out`. Full-file replay is pinned with
`setarch -R` because the un-pinned outcome is stack-address dependent (see
below).

## Observed

- Full pinned file, ASLR pinned, three runs each (`evidence/sweep.out`):
  - count 4: safe, `CAPTURED len=12 params0=0x04 params_len=5`.
  - counts 8, 16, 32, 64, 96, 128, 255: **both sinks in one process**;
    parser returns, captured `params0=0x06`, `params_len=7`, and the
    outbound request length is `769` (`0x0301`), i.e. the OOB `memcpy`
    overwrote both bytes of the sink's `length` variable. 21/21 runs.
- Pinned-function harness, same counts (`evidence/sweep.out`): count 4
  clean; 5..96 captured count `0x00`, len 1; 128 reaches sink 2 with count
  `0x06` and length `257` (`0x0101`); 255 faults (`rc=139`) in 3/3 runs.
  So the earlier "second sink only by direct call" statement is scoped to
  the counted response shapes then exercised, not to every response count.
- `frames.out` (GDB, full file, count 128): parser frame has
  `attrs=0x…e0a4`, `&i = attrs+20`, `&count = attrs+26`,
  `&len = attrs+27`;
  sink-2 frame has `&length = buf+12`. Six accepted writes
  (`01 02 03 04 01 03`) leave `count=6`; the 5th and 6th bytes land at
  `buf+12` and `buf+13`, making `length=0x0301`. The outbound length is a
  consumed field, not merely a neighbouring byte.
- Chosen-byte probe (`evidence/chosen.out`): patching the 5th accepted ID of
  the 128-ID reply to `0x01` keeps sink 2 reachable (len 257); `0x02`,
  `0x03`, `0x04` each cause SIGSEGV in the parser before sink 2. The byte
  that would set `length`'s low byte also perturbs the parser's own frame,
  so **no freely chosen outbound length was demonstrated**.

## Negative result and limits

- No count produced `0xff` at the second sink in the same process. The
  frame corruption terminates the loop with `count=6` (full file) or `0x00`
  (harness, most counts) before the declared 255 is handed on. The
  advisory's 255-count second-sink claim remains external.
- Without `setarch -R`, 10 direct runs of the full-file shim at count 128
  reached sink 2 in 3 runs and faulted in 7; at count 255, 2 reached and 8
  faulted. The exact post-corruption loop state is stack-layout dependent;
  pinned runs are reproducible, un-pinned runs are not a pass/fail oracle.
- Stubs stand in for unrelated daemon services; this is not a live
  `bluetoothd`, not BR/EDR delivery, and not a network path.
- Accepted bytes stay in the upstream filter alphabet 1..4. No chosen
  address, no control-flow slot with a chosen value, no benign command
  side effect.

## Grades after this experiment

R1/R2/R3 YES at pinned-function/pinned-file harness scope; R4 LIMITED
(two sinks now measured in one process from the whole pinned file, with a
consumed `length` field derived from accepted bytes); R5 NO;
`established=false`. W403 replay was grade-neutral and remains closed; no
replay is owed for this grade-neutral depth evidence.
