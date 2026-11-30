# frontier brief — snap7serverwrite2shell (CVE-2026-138109)

## Ground truth (claim verified against primary sources)

- Claim: davenardella/snap7 <= 1.4.3 S7 Server WriteVar handler
  `TS7Worker::PerformFunctionWrite()` in `src/core/s7_server.cpp` takes the
  one-byte wire field `ReqParams->ItemsCount` with no clamp and uses it to
  index fixed `MaxVars=20` stack arrays, giving a remotely triggerable
  stack-based buffer overflow.
- NVD (`CVE-2026-138109`, fetched from the NVD 2.0 API, receipt
  `lab/frontier/snap7serverwrite2shell/nvd.json`): published
  `2026-11-29T04:17:09.113`, CNA `cna@vuldb.com`, CWE-119/121, CVSS 4.0 5.5
  `AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:L/E:P`, CVSS 3.1 7.3
  `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L`. All intake fields match.
- Upstream issue `davenardella/snap7#42` (open, 2026-11-04, receipt
  `issue42.json`) supplies the 12-byte PDU and the ASan claim. Draft PR #44
  (receipt `pr44.json`) is client-side only and explicitly excludes #42;
  **no vendor fix is claimed**.
- Affected pin: `30f37da3114024a71ba93f7fd855c680b97a406f` (1.4.3 HEAD).

## Source-bound mechanism

In the pinned blob (`s7_server.cpp.pinned`, sha256 `69f1cdf9…b350f`) the
sibling read handler clamps at `:516-517`:

```c
if (ReqParams->ItemsCount>MaxVars)
    ReqParams->ItemsCount=MaxVars;
```

`PerformFunctionWrite()` has no such guard. It reads
`ItemsCount=ReqParams->ItemsCount` at `:734` (a single wire byte,
`s7_types.h:450`), then at `:738` performs
`ReqData[c]=PReqFunWriteDataItem(pbyte(PDUH_in)+StartData)` into
`TReqFunWriteData ReqData[MaxVars]` (`:718`, pointer slot 8 bytes on x86-64),
and at `:756` `ResData->Data[c]=WriteArea(...)` into `byte Data[MaxVars]`.
`MaxVars=20` (`s7_types.h:49`), so wire count 0xFF drives 235 excess pointer
slots / 1880 bytes past `ReqData`. Dispatch reaches it via
`PerformPDURequest` at `:208` and `IsoPerformCommand` at `:179`.
`CheckPDU_in` accepts the claimed 12 bytes (ParLen=2, DataLen=0, header=10).

## Local experiment

`lab/frontier/snap7serverwrite2shell/` pins the raw blobs and the upstream
tarball. `genfn.py` re-extracts pinned function lines 715–777 **verbatim** at
build time with a `#line` directive back to `src/core/s7_server.cpp`; the sink
is never re-typed. `harness.cpp` supplies only a minimal shim and calls the
verbatim function with the exact issue PDU. `wire-probe.cpp` separately
compiles the whole pinned tarball and sends the same PDU over real TCP to a
pinned server bound to 127.0.0.1:1102 (port 102 is not bindable by uid 1000).

- R1 deterministic: gcc and clang ASan builds both abort on the claimed
  `32 01 00 00 00 01 00 02 00 00 05 FF`; no timing or state.
- R2 accounting observed: `wire_items=255 maxvars=20 ptr_slot_bytes=8`,
  `accounting first_oob_index=20 overflow_slots=235 overflow_bytes=1880`
  (`evidence/gcc-asan.log`, `evidence/clang-asan.log`).
- R3 observed writes: gcc `WRITE of size 8` at `s7_server.cpp:738`, frame
  `[64, 224) 'ReqData' (line 718) <== Memory access at offset 224 overflows
  this variable`; clang the same at `s7_server.cpp:738:13`, `[32, 192)`.
  Both rc 1.
- Real loopback wire measured (`evidence/wire-real.log`): COTP CR/CC then DT
  frame `0300001302f0803201000000010002000005ff` (19 bytes), ASan in server
  worker thread T2 with frames
  `PerformFunctionWrite() s7_server.cpp:738` →
  `PerformPDURequest(int&) s7_server.cpp:208` →
  `IsoPerformCommand(int&) s7_server.cpp:179` →
  `TIsoTcpWorker::ExecuteRecv() :59` → `TS7Worker::ExecuteRecv() :114` →
  `TIsoTcpWorker::Execute() :97` → `TMsgWorkerThread::Execute()
  snap_tcpsrvr.cpp:116`. This matches the issue's reported chain. Repeated
  runs reproduced it.
- Chosen bytes: `evidence/bytes.log` reports
  `chosen_bytes wire_offsets=16..23 out_offsets=24..31 count=8
  bytes=deadbeef5a5aa5a5 canary32=0xab`; `evidence/bytes2.log` reports
  `wire_offsets=16..19 out_offsets=28..31 count=4 bytes=11223344
  canary32=0xab`. These bytes come from the crafted wire buffer; the guarded
  output copy is made by the harness's `WriteArea` test double at chosen
  offsets past `MaxVars`, not by the vulnerable sink.
- Controls: safe count 1 (`answer_size=15`) and boundary count 20
  (`answer_size=34`) are ASan-clean on the vulnerable function. The DERIVED
  clamp control (sibling read-handler guard, **not vendor**) turns wire count
  255 into `answer_size=34`, identical to safe count 20, with no ASan report
  under both compilers; derived safe count is clean too.
- `sh run-all.sh` → `replay.log`, `RUN_ALL_OK 49 PASS / 0 FAIL`, rc 0; clean
  copy replay recorded in `clean-replay.log` (see PROVENANCE for the exact
  temporary-index `git archive` command).

Exact URLs, hashes, frames and limits: `lab/frontier/snap7serverwrite2shell/PROVENANCE.md`.

## Rung-4 feasibility and ceiling

R1 is pinned in the verbatim function and also measured on a real loopback
wire. R2/R3 are measured as above. Rung 4 is **LIMITED**: real wire and
chosen wire bytes at chosen offsets past the fixed capacity are demonstrated,
but the byte placement uses a harness test double and there is no pointer,
instruction-pointer, command or target-process control. Rung 5 is NO — no
execution, persistence, privilege change or witness. No upstream fixed blob
exists; the clamp control is derived from the sibling read handler.

Negative results preserved: the issue's non-published exploit is not available
here; no non-ASan post-overflow fate was probed; no standard-port-102 test was
possible as this user; R5 unclaimed; no independent witness yet
(`established=false`).

## Cheapest next experiment

Ask an independent witness to replay the temporary-index clean archive and
confirm the pinned hashes plus the gcc/clang/wire ASan traces, then steer the
real-wire probe to chosen byte patterns and measure whether any of the 235
overflowing pointer slots survive far enough to influence a subsequent server
call in the same worker. Do not upgrade to R5 without a pointer/IP observation.
