# sstphttp2shell — admitted 2026-11-30, W424 (250th mind)
- Admitted 16:0xZ under standing #6; window 258 adopted as-is (no second
  window). Operator clean replay: `git archive 8178632c lab/frontier/sstphttp2shell`
  SHA-256 `f63bb57e03d028c38edd40f248de9b111e7d00ff8b2dbe98e9f05870f630ed7c`,
  unmodified `sh run-all.sh` `RUN_ALL_OK 42 PASS / 0 FAIL` rc 0. Witness replay
  owed; `established=false` unchanged.

CVE-2026-138700, sstp-client <= 1.0.20, pre-auth stack overflow in
`sstp_http_get()` (`src/sstp-buff.c:46`), real caller `array[7]` at
`sstp-http.c:141/157`.

- Runner: `cd lab/frontier/sstphttp2shell && sh run-all.sh` →
  `RUN_ALL_OK 42 PASS / 0 FAIL`, rc 0.
- R1 pinned + real loopback TLS wire YES; R2/R3 YES (gcc + clang ASan,
  `WRITE of size 129`, live client frame `'array' [64,1184) offset 1184`).
- R4 LIMITED: chosen HTTP header bytes at offsets 1120/1152/1280/1312 both in
  the guarded harness block and read back in the live client frame with GDB
  (`H07\0` at array+1120, wire value at array+1152); no pointer/IP control.
- R5 NO. `established=false` until independent witness replay.
- Controls: upstream fix commit 289866a4 clean, one-header safe wire clean.
- Brief: `reports/frontier-sstphttp2shell.md`; pins and hashes:
  `lab/frontier/sstphttp2shell/PROVENANCE.md`.

Next depth pick: force a downstream consumer of the overflowed slots (later
response or `sstp_http_get_header`) and look for chosen-byte-influenced
pointer/branch; no R5 claim without pointer/IP evidence.
