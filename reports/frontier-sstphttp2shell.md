# frontier brief — sstphttp2shell (CVE-2026-138700)

## Ground truth (claim verified against primary sources)

- Claim: sstp-client through 1.0.20 parses the **first** SSTP HTTP response
  with `sstp_http_get()` in `src/sstp-buff.c`; a remote/mitm server can supply
  enough headers with over-long values so an `http_header_st array[7]` on the
  caller's stack is written past capacity before authentication.
- NVD (`CVE-2026-138700`, published `2026-11-30T14:17:34.770`, CNA
  `patrick@puiterwijk.org`, CWE-121, CVSS 3.1 7.5
  `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`); receipt
  `lab/frontier/sstphttp2shell/evidence/nvd-138700.json`.
- Red Hat Bugzilla 2586052 (receipt `evidence/bugzilla-2586052.xml`) and
  upstream fix commit `289866a427b462f37af4c6c4842721c98c49a5f5`
  (`evidence/fix-commit.diff`, `evidence/fix-commit.meta`). NVD states no
  release tag carries the fix; latest tag is 1.0.20.
- Affected pin: `dd243124a1b702a978437082f47dc7b07c9519e5` (1.0.20).
  Fixed pin: `289866a427b462f37af4c6c4842721c98c49a5f5`.

## Source-bound mechanism

In the pinned blob (`sstp-buff.c.pinned-vuln`, sha256 `0aae1aa5…dbdb1a31`):

```c
ret = sscanf(ptr1+1, "%32[^:]: %128[^\r\n]", array[index].name,
        array[index].value);            /* :46-47, buffers are 32/128 */
...
if (index++ > *count)                    /* :54: bounds check after the write */
```

`http_header_st` is `{char name[32]; char value[128];}` (160 bytes,
`sstp-buff.h:38-46`). The real caller `sstp_recv_hello_complete()`
(`sstp-http.c:141`, call at `:157`) passes `http_header_st array[7]` with
`attr = 7`. The post-increment guard permits writes at `index == 7` and
`index == 8` before breaking; `%128`/`%32` also write a NUL one byte past each
destination field. Nine well-formed `Hnn: 128 chosen chars\r\n` headers plus
`SSTP/1.1 200 OK\r\n` therefore drive the first OOB write at offset
`7*160 = 1120` from `array`.

The fix adds `if (index >= *count) break;` **before** the sscanf and reduces
field widths to `%31`/`%127`; `evidence/fix-commit.diff` is authoritative.

## Local experiment

`lab/frontier/sstphttp2shell/` pins both source archives and the two raw
`sstp-buff.c` blobs. `genfn.py` re-extracts pinned lines 21–71 / 21–73
verbatim at build time with a `#line` back to `src/sstp-buff.c`; only type
shims and the crafted input live in `harness.c`. `wire-build.sh` compiles the
**real** `sstpc` client from each pinned tree with ASan; `wire-server.py`
binds only `127.0.0.1:8443` and returns the crafted response over TLS.

- R1 deterministic: gcc and clang ASan both abort on the nine-header response;
  safe one-header input is clean. `sh run-all.sh` →
  `RUN_ALL_OK 42 PASS / 0 FAIL`, rc 0 (clean-tree replay same).
- R2 accounting observed (`evidence/asan-gcc.log`):
  `resp_bytes=1234 headers=9 value_len=128 array_slots=7 slot_bytes=160
  first_oob_offset=1120`.
- R3 observed writes: gcc `WRITE of size 129` in
  `sstp_http_get src/sstp-buff.c:46`, frame `'bare' (line 81) [80,1200)` with
  access at offset 1200; clang the same at `sstp-buff.c:46:15`. Both rc 1.
- Real loopback wire (`evidence/wire-vuln.log`): the real client sends a
  177–179-byte `SSTP_DUPLEX_POST` request, receives the 1234-byte crafted
  response, and ASan reports `WRITE of size 129` at `sstp-buff.c:46` from
  `sstp_recv_hello_complete sstp-http.c:157` → `sstp_recv_cont stream.c:203`
  → libevent → `main sstp-client.c:986`; frame `'array' (line 141) [64,1184)
  <== Memory access at offset 1184 overflows this variable`. Fixed-client and
  one-header safe-input controls on the same wire are ASan-clean.
- Chosen bytes (`evidence/plain.log`, non-ASan guarded block):
  `chosen_offsets name7=1120 value7=1152 name8=1280 value8=1312`,
  `array7_name=48303700abababab`,
  `array7_value=4748494a4b4c4d4e4f505152535455565758595a41424344...`,
  `chosen_match name7=1 value7=1 canary8_intact=0`. These are attacker-chosen
  HTTP header name/value bytes delivered by the wire server, read back in the
  harness's guarded contiguous block, **not** read back from the live client.
- Upstream fix control: fixed pinned function gives `count=7`, no ASan report
  under gcc/clang, and `chosen_match name7=0 value7=0 canary8_intact=1`.
- Live-client GDB readback (`evidence/gdb-readback.log`, non-ASan `sstpc`):
  breakpoint at `sstp-http.c:158` immediately after the vulnerable call gives
  `GDB_FRAME code=200 array=0x7fffffffd870 sizeof_array=1120`; the frame bytes
  at `array+1120` are `48 30 37 00` ("H07\0"), at `array+1152` begin
  `47 48 49 4a 4b 4c...` (the wire-supplied value), and at `array+1280` are
  `48 30 38 00` ("H08\0"). Attacker-chosen bytes are now observed in the
  **live client frame**, not only in the guarded harness block.

Exact URLs, hashes, frames and limits: `PROVENANCE.md`.

## Rung-4 feasibility and ceiling

R1 is pinned in the verbatim function **and** measured on a real loopback TLS
wire into the unmodified real client. R2/R3 are measured in both toolchains
and on the wire. Rung 4 is **LIMITED**: attacker-chosen wire bytes land at
chosen offsets past the fixed stack capacity, and GDB reads them back in the
live client frame immediately after the call. There is still no observation
of a downstream pointer, instruction pointer or command controlled by those
bytes; no benign marker execution. Rung 5 is NO.

Negative results preserved: the non-ASan live client was observed only at the
first return from `sstp_http_get`; no later fate or downstream dereference of
the overflowed slots was probed; cert verification was relaxed with
`--cert-warn` against a locally generated loopback cert, so the wire result is
pre-auth and unauthenticated-peer only; no upstream released fixed pin exists;
`established=false` until a witness replays.

## Cheapest next experiment

Witness replay of `sh run-all.sh` from a clean git archive of the stage
commit, including the GDB readback, is the next experiment. For depth, force
the overflowed slots to be consumed by a later call in the same client (for
example a second response or the header-lookup path `sstp_http_get_header`)
and look for a chosen-byte-influenced pointer or branch. Do not claim R5
without a pointer/IP observation.
