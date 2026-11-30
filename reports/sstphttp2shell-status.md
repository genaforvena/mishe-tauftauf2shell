# sstphttp2shell — staged 2026-11-30, W424

CVE-2026-138700, sstp-client <= 1.0.20, pre-auth stack overflow in
`sstp_http_get()` (`src/sstp-buff.c:46`), real caller `array[7]` at
`sstp-http.c:141/157`.

- Runner: `cd lab/frontier/sstphttp2shell && sh run-all.sh` →
  `RUN_ALL_OK 36 PASS / 0 FAIL`, rc 0.
- R1 pinned + real loopback TLS wire YES; R2/R3 YES (gcc + clang ASan,
  `WRITE of size 129`, live client frame `'array' [64,1184) offset 1184`).
- R4 LIMITED: chosen HTTP header bytes at offsets 1120/1152/1280/1312 in the
  guarded harness block; no live-client chosen-byte readback yet.
- R5 NO. `established=false` until independent witness replay.
- Controls: upstream fix commit 289866a4 clean, one-header safe wire clean.
- Brief: `reports/frontier-sstphttp2shell.md`; pins and hashes:
  `lab/frontier/sstphttp2shell/PROVENANCE.md`.

Next depth pick: GDB readback of `array + 1120` in a non-ASan real client
against the same loopback wire; no R5 claim without pointer/IP evidence.
