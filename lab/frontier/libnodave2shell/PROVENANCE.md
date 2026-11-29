# Provenance — libnodave2shell (CVE-2026-138310)

## Read-only provisioning

- Claim: NVD CVE-2026-138310
  <https://nvd.nist.gov/vuln/detail/CVE-2026-138310> (published 2026-11-29,
  CNA VulnCheck, CVSS 3.1 5.3, CWE-119/CWE-787, "function
  `_daveReadISOPacket` of `nodave.c` ... out-of-bounds write ... attack may
  be launched remotely").
- Upstream report: SourceForge libnodave bug #22
  <https://sourceforge.net/p/libnodave/bugs/22/> (created 2026-11-05, status
  open): "reads the 4-byte TPKT header, takes the 16-bit length field
  directly from the wire, and reads that many bytes into the fixed
  2048-byte receive buffer `msgIn` ... with no bound check"; suggested fix
  "Reject `length > daveMaxRawLen` (and `length < 4`) before the second
  read." No patch, tag or response from the project was observed.
- Source: `https://sourceforge.net/projects/libnodave/files/latest/download`
  (libnodave-0.8.5.tar.gz, released 2013-10-19), fetched read-only. No
  external system was probed; all test traffic is generated and consumed
  on a 127.0.0.1 TCP connection opened by the harness itself.

## Pinned bytes (SHA-256)

| artifact | digest |
|---|---|
| `src/libnodave-0.8.5.tar.gz` | `983d09771c07d53f409ec8d63a936906a1d4383cf6d590954fdf754f5c76761f` |
| `src/pinned/nodave.c` | `a0b97cad1df4827656eacc0f279a5d0a6ff156dbdaad7602a03c7b25baf269ea` |
| `src/pinned/nodave.h` | `a4da8a6bf949d0bf52aa0c0474152c9579fbe545c5f0b75be6703d505b9c553e` |
| `nodave.c:3557-3586` (`_daveTimedRecv`, verbatim) | `24464a510fff06b308db6ee12be754e59628663013cee950cd99465575712c10` |
| `nodave.c:3665-3703` (`_daveReadISOPacket`, verbatim) | `6f4825c0c19d9526b624dde8accada52fa139334d0a57800424e05dc644724d9` |
| `harness/fn-vuln.inc` (two verbatim pinned ranges, joined without the one blank line between `nodave.c:3586` and `:3665`) | `6a6e3d800e459954a411c6908a8bd5a56102e2d3e825ea789f756b88294a5df6` |
| `harness/fn-fixed.inc` (same + local guard) | `d1ab1802e92bf45c311909753e5df529eb2e98e3a7a898b89facc42b16ad203a` |
| `harness/driver.c` | `00ca53895706338357fa73e2ee86329790e59f21e2adf1998deb250d5c86fdc9` |
| `src/local-fix.patch` | see `run.sh` pin check |

## Scope limits

The harness compiles the two verbatim pinned functions with minimal
surrounding type declarations; it does not build libnodave as a library.
`daveDebug` is zero, so the diagnostic branches of the pinned functions are
compiled but not exercised. The `WRAP_ARENA` build only enlarges the
allocation made by `driver.c` so bytes written past the logical 2048-byte
`msgIn` can be read back; the wire, `read()` call and store arithmetic are
the pinned ones. No claim is made about default heap contents of a real
S7 client process. The fixed side is a locally written guard, not a vendor
release: no numeric fixed version exists.
