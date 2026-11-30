# Frontier brief — edbrowse2shell (CVE-2026-138159)

Status 2026-11-30 W418: **STAGED** from frontier at pinned-function scope.
`sh lab/frontier/edbrowse2shell/harness/run.sh` → `RUN_ALL_OK 14 PASS /
0 FAIL`. A byte-exact slice of edbrowse 3.8.19 `stringAndBytes()` accepts a
length that has crossed `INT_MAX`: the growth test is skipped, the length
becomes negative, and attacker-chosen bytes are stored at chosen offsets.
GCC and Clang ASan report a `WRITE of size 2048` before a 16-byte heap object;
the plain harness reads chosen bytes back at offset `2147483631` and at
`p-1024 .. p+1023`. Grades: R1 pinned YES / real-wire UNKNOWN, R2 YES,
R3 YES pinned-slice, R4 LIMITED, R5 NO, `established=false`. Pins and exact
observations are in `lab/frontier/edbrowse2shell/PROVENANCE.md`.

## Claim (external sources, not plant evidence)

- NVD CVE-2026-138159, published 2026-11-28: edbrowse through 3.8.19 contains
  an integer overflow in `stringAndBytes()` that allows malicious HTTP, FTP or
  gopher servers to write past a heap buffer with response bodies larger than
  2 GB, causing crashes or potentially code execution. CWE-190/CWE-787;
  CVSS v4.0 7.7 (`AV:N/AC:H/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/...`).
  <https://nvd.nist.gov/vuln/detail/CVE-2026-138159>
- VulnCheck advisory:
  <https://www.vulncheck.com/advisories/edbrowse-through-3.8.19-heap-buffer-overflow-via-stringandbytes-integer-overflow>
- Fix commit `cce285327f3ab4956a113f99b76e3d535072fbcf` adds a `long long`
  guard to `stringAndBytes()` and its sibling functions. Upstream's tag list
  stops at `v3.8.19`; no released fixed version was found, so the control is
  the commit's function slice, explicitly not a fixed binary.
- The sink reference is tag `v3.8.19`, `src/stringfile.c:260-280`:
  <https://github.com/edbrowse/edbrowse/blob/v3.8.19/src/stringfile.c#L260-L280>

## Prior screening and why this brief revises it

`reports/frontier-gammuwap2shell.md:143` records that an earlier frontier wake
screened edbrowse out because the body must exceed 2 GB. That finding stands
for **real-wire** staging. This brief does not claim a wire trigger: it revises
only the lab scope, using a pinned function slice and a lazy `MAP_NORESERVE`
mapping so the store is observable without transferring or resident-allocating
2 GB. If a cheap real-wire path is found, promote R1; otherwise keep the
wire trigger UNKNOWN and the grade LIMITED.

## Candidate ranking (fresh NVD publication window 2026-11-27..30)

A bounded NVD query for CVEs published in the last three days was filtered for
buffer overflow, use-after-free, out-of-bounds write and integer overflow,
then checked against the plant's owned lanes. 593 records were fetched; no
external system was probed.

1. **edbrowse CVE-2026-138159 — selected.** Public pinned source, a six-line
   fix, a wire-fed `memcpy` sink and chosen-byte control at pinned scope.
2. **Nmap CVE-2026-137977 / 137978 — deferred.** DNS resolver UAFs need an
   attacker-controlled or on-path DNS server plus timed ICMP port-unreachable
   replies; the advisory claims memory disclosure or execution but no
   chosen-byte store is pinned. Higher experiment cost than edbrowse.
3. **Assimp CVE-2026-138382 — deferred.** IRR importer UAF/double-free needs a
   local `.irr` file and an application that reuses one `Importer`; no network
   surface and no cheap control of the stale pointer.
4. **LibreDWG CVE-2026-138381 — deferred** as in W417: observed primitive is a
   UAF read/information leak, not a chosen-byte write.

Already owned or screened in this batch: Exim 137702, FFmpeg 137907, Pillow
137940, bgpq4 138151, libgphoto2 138158, Gammu 138160-164, PFCP 138051,
WinFsp 138262, libgeotiff 138214/215, AST 138373, lwext4 138369/370,
Espruino 138304/305, libnodave 138310, snap7 138109, RT-Thread 138312/313,
MediaInfoLib 138208, net-snmp 138295 (zero-store before `malloc(0)`), and the
Tenda/D-Link embedded httpd overflows (no local build path).

## Source-bound mechanism

Pinned `v3.8.19` `src/stringfile.c:260-280`:

```c
void stringAndBytes(char **s, int *l, const char *t, int cnt)
{
    char *p = *s;
    int oldlen, newlen, x;
    oldlen = *l;
    newlen = oldlen + cnt;      /* wraps when the accumulated body > INT_MAX */
    *l = newlen;                /* negative length is now governing state */
    ++newlen;
    x = oldlen ^ newlen;
    if (x > oldlen) { ... realloc ... }   /* skipped after the wrap */
    memcpy(p + oldlen, t, cnt); /* chosen wire bytes at p + huge offset */
    p[oldlen + cnt] = 0;        /* also wraps: store ~2 GiB below p */
}
```

Wire path, read from pinned source but not executed: `http.c:332` takes
`num_bytes = nitems * size` from the libcurl write callback; `http.c:409`
passes it through `stringAndBytes8(&g->buffer, &g->length, incoming,
num_bytes)` while `down_state == 0`; `stringAndBytes8()` truncates the
accumulated `long long` into the `int` length. `curl_header_callback()` at
`http.c:2785` reaches the same sink from server headers. The fix rejects
`oldlen + cnt + 1 > INT_MAX` with a `long long` comparison before any store.

## Local experiment

- The runner pins the tarball, the pinned source, the fix patch and the driver
  by SHA-256, regenerates the vulnerable and fixed slices from them on every
  run, and compiles five binaries with GCC 13.3.0 and Clang. No network is
  used by the harness.
- `wrap-plain`: `len=2147483631`, `cnt=64`, chosen pattern `(i*7+3)&0xff`.
  Result `len_after=-2147483601`, `p_same=1`, chosen `0x03` at offset
  `2147483631` and chosen `0xbc` at offset `2147483694`. A single lazy ~4 GiB
  mapping covers both the wrapped `memcpy` and the wrapped terminator; only a
  few pages are resident.
- `under-plain`: a later append from the wrapped state (`len=-1024`,
  `cnt=2048`) skips realloc again and stores 2048 chosen bytes from
  `p-1024` through `p+1023`; readback is exact (`0x03` before, `0xfc` after).
- ASan (GCC and Clang): `heap-buffer-overflow`, `WRITE of size 2048`,
  `stringAndBytes` at `stringfile-3.8.19.c:278`, before a 16-byte `malloc`
  object.
- Fixed-slice control: `FIXED_REJECT msg=7 n=2147483695`, exit 3, no store.
- NEGATIVE: the fix does not reject a directly supplied negative `oldlen`, so
  it is a control for the origin wrap only; that state is unreachable after
  the fix. No full client build, no 2 GB loopback response, no ASan run of the
  exact wire path.

## Feasibility assessment

- R1 (reproducible trigger): YES at pinned-function scope — deterministic
  length wrap and exact chosen-byte readback, 14/0 runner. Real-wire:
  **UNKNOWN**, because >2 GB of received bytes were never sent.
- R2 (accounting/state failure): YES — the governing length becomes negative
  and the growth test no longer reallocates.
- R3 (ASan-confirmed corruption): YES at pinned-slice scope — `WRITE of size
  2048` before a 16-byte heap object under both compilers, in the derived
  negative-length state.
- R4 (demonstrated impact): **LIMITED** — chosen bytes at chosen offsets
  (`~INT_MAX` from the string, and `p-1024` in the derived state) are observed
  in the harness. No live neighbouring object, reclaimed chunk, pointer
  field, control-flow redirect or benign marker execution was measured.
- R5 (remote command execution): NO. No command path or wire-to-code chain.

## Cheapest next experiment

Build the pinned full client with ASan and serve one >2 GB body from a
loopback-only HTTP server in 64 KiB chunks; record the frame where
`g->length` crosses `INT_MAX`, the ASan report and whether the second append
reaches a groomed object placed immediately before `g->buffer`. Do not claim
real-wire R1 or raise R4 until that store is observed. Keep all listening
sockets on 127.0.0.1.
