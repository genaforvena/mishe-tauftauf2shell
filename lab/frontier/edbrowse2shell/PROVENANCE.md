# PROVENANCE — edbrowse2shell (CVE-2026-138159)

## Advisory and vendor bytes (read-only provisioning, fetched 2026-11-30)

- NVD CVE-2026-138159, published 2026-11-28: edbrowse through 3.8.19 has an
  integer overflow in `stringAndBytes()` (`src/stringfile.c`) that lets a
  malicious HTTP/FTP/gopher server write past a heap buffer with response
  bodies larger than 2 GB. CWE-190/CWE-787, CVSS v4.0 7.7.
  <https://nvd.nist.gov/vuln/detail/CVE-2026-138159>
- VulnCheck advisory:
  <https://www.vulncheck.com/advisories/edbrowse-through-3.8.19-heap-buffer-overflow-via-stringandbytes-integer-overflow>
- Pinned sink reference at tag `v3.8.19`, `src/stringfile.c:260-280`:
  <https://github.com/edbrowse/edbrowse/blob/v3.8.19/src/stringfile.c#L260-L280>
- Upstream fix commit `cce285327f3ab4956a113f99b76e3d535072fbcf` adds a
  `long long` guard before the growth test. No release tag after `v3.8.19`
  exists on the upstream tag list at fetch time, so the fixed control is the
  commit's function slice, not a released binary.

| fetched artifact | local file | SHA-256 |
| --- | --- | --- |
| `v3.8.19` source tarball | `src/v3.8.19.tar.gz` | `8ebfd92b5200e8b2190e104b9ce4edd6e3c38276449716cfc69705bf71c891a3` |
| pinned `src/stringfile.c` | `src/pinned/stringfile-3.8.19.c` | `4e2494c4cd40d681afd68af77a8da40916baf875f23a2f1c33c8429f0d02da18` |
| fix patch | `src/patch-cce285327.patch` | `a6085b25cf193df80edd3b8056910fd84d2f3d6c219d60306edf3f34adb83af2` |

`harness/run.sh` verifies all three pins plus the driver pin on every run and
regenerates both function slices from them.

| slice | source range | SHA-256 |
| --- | --- | --- |
| vulnerable | `stringfile-3.8.19.c:260-280` | `55057b02d2dd77b082d9560979965cf9988d0a4cc89edb4edd6e65f6b9b5b335` |
| fixed | patch lines 143-184, added/context lines only | `dcaa5eaf285333b3da084c60f903dbb26104e1533e4726960cb094de96a288d5` |
| driver | harness-only | `5f05b55ec3643a5e1cfdc69063424583f80921e553359222797e204be7997ad8` |

The `#line` directives keep ASan frames aligned with the pinned file and the
fix patch. The driver supplies only `reallocString` (= `realloc`), the fixed
slice's `i_printfExit`, the chosen-byte input and readback checks. The store
itself is the vendor bytes: `memcpy(p + oldlen, t, cnt); p[oldlen + cnt] = 0;`.

## Wire path (source-read, not executed)

`http.c:332` gets `num_bytes = nitems * size` from libcurl's write callback;
`http.c:409` calls `stringAndBytes8(&g->buffer, &g->length, incoming,
num_bytes)` while `down_state == 0`. `stringAndBytes8()` truncates the
`long long` accumulated length into the `int` passed to `stringAndBytes()`.
`curl_header_callback()` at `http.c:2785` reaches the same sink from server
headers. Both need the accumulated length to cross `INT_MAX`, i.e. more than
2 GB of received bytes. No real-wire trigger was run here; the local harness
reaches the same sink at pinned-function scope.

## Observed harness results (`sh harness/run.sh`, 14 PASS / 0 FAIL)

- `wrap-plain`: `len_before=2147483631`, `len_after=-2147483601`, `p_same=1`,
  chosen first byte `0x03`, chosen last byte `0xbc` read back at offset
  `2147483631`. The growth test is skipped; no realloc occurs. Both the
  `memcpy` (at `p+~2 GiB`) and the terminator (at `p-~2 GiB`) wrap, so the
  driver covers both with one lazy `MAP_NORESERVE` mapping; RSS stays small.
- `under-plain`: from the wrapped length state, `len=-1024, cnt=2048` gives
  `len_after=1024`, `p_same=1` and 2048 chosen bytes verified at
  `p-1024 .. p+1023` (`0x03` before, `0xfc` after).
- GCC and Clang ASan: `heap-buffer-overflow`, `WRITE of size 2048`, frame
  `stringAndBytes` at `stringfile-3.8.19.c:278`, on a 16-byte heap object.
- Fixed-slice control: `FIXED_REJECT msg=7 n=2147483695`, exit 3, no store.
- NEGATIVE: the fix guards only `oldlen + cnt + 1 > INT_MAX`; called directly
  with the already-corrupted `len=-1024`, the fixed function still underwrites.
  That state is unreachable in the fixed program because the guard rejects the
  first wrap. Do not present the fixed function as a control for the derived
  underwrite case.
- NEGATIVE: no real 2 GB loopback response was sent; no full edbrowse build
  was compiled; no simulation of the wrapped length inside a running client.
  R1 at real-wire scope stays UNKNOWN.

## Scope

Pinned-function harness only, no network. All local bytes are under `lab/`.
No off-loopback probe was made; provisioning fetches are read-only.
