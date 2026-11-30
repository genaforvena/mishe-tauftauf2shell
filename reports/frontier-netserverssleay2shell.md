# Frontier brief — netserverssleay2shell (CVE-2026-124302)

Status 2026-11-30 W417: **STAGED** from frontier.
`sh lab/frontier/netserverssleay2shell/harness/run.sh` → `RUN_ALL_OK 30 PASS /
0 FAIL`. A real loopback TLS PSGI request makes Net::Server 2.018 call the
vendor `Net::Server::Proto::SSLEAY::close()` twice on the same client. ASan
reports `attempting double-free` in `SSL_free` for a 112-byte
`X509_VERIFY_PARAM` allocated inside `SSL_new`;
the plain server segfaults 3/3 times. The CPANSec-patched server and a
single-close safe endpoint are clean. Grades R1/R2/R3 YES at real-wire scope,
R4 NOT CLAIMED, R5 NO, `established=false`. Pins and commands are in
`lab/frontier/netserverssleay2shell/PROVENANCE.md`.

## Claim (external sources, not plant evidence)

- CPANSec CNA CVE-2026-124302, published 2026-11-29: Net::Server::Proto::SSLEAY
  through 2.018 frees the TLS session stored on a client socket but leaves the
  stale pointer in place. A second close shuts down and frees it again. The CNA
  names a remote client requesting a PSGI streaming endpoint and CWE-415.
  <https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/124xxx/CVE-2026-124302.json>
- The CNA's patch is CPANSec CVE-2026-124302-r1; no fixed release is listed.
  <https://security.metacpan.org/patches/N/Net-Server/2.018/CVE-2026-124302-r1.patch>
- Duplicate screening found no existing Net::Server/SSLEAY report, charter or
  target window. The admitted `perl2shell` mind is explicitly scoped to Perl
  CVE-2026-15534, not all CPAN modules. No external system was probed.

## Candidate ranking

A bounded rescan used the GitHub contents API for all 201 cvelistV5
`cves/2026/138xxx/` records and fetched only promising new memory-safety records
and patches. The 2026 directory listing's highest numeric batch is `138xxx`;
direct `139xxx` through `142xxx` requests returned 404.

1. **Net::Server CVE-2026-124302 — selected.** Pure-Perl vendor server, public
   patch, no build dependency, and a real loopback TLS trigger already reaches
   ASan-confirmed double-free with fixed/safe controls.
2. **LibreDWG CVE-2026-138381 — deferred.** Public 1 MB DXF and a six-line
   ownership fix are tractable, but the observed fault is a UAF read/information
   leak, not a chosen-byte write.
3. **WinFsp CVE-2026-138262 — deferred.** Precise five-line kernel-pool bounds
   fix, but the sink requires a mounted Windows filesystem; no Linux-host
   reproducer path is available.

RT-Thread records were already rejected as admitted duplicates or weaker
non-write primitives in `reports/frontier-checkmk2shell.md`.

## Source-bound mechanism

Pinned Net-Server 2.018 `lib/Net/Server/Proto/SSLEAY.pm:160-173`:

```perl
sub close {
    my $sock = shift;
    if ($sock->SSLeay_is_client) {
        if (my $ssl = ${*$sock}{'SSLeay'}) {
            ...
            Net::SSLeay::shutdown($ssl) if $should_shutdown;
            Net::SSLeay::free($ssl);
        }
    }
    ...
    return $sock->SUPER::close(@_);
}
```

The `SSLeay` hash entry survives the first free. `Net::Server::PSGI.pm:81-85`
returns `$self->{'server'}->{'client'}` as the streaming writer. After the
application closes that writer, `Net::Server.pm:707-724` executes
`$prop->{'client'}->close` again. The second call reads the same stale pointer
and reaches `Net::SSLeay::free()` again.

The vendor patch changes only line 163 to
`if (my $ssl = delete ${*$sock}{'SSLeay'})`, clearing ownership before the first
free. The patched second close therefore skips the SSL handle.

## Local experiment

- Exact 2.018 tarball, SHA-256 `4d6bd1ad…`; exact CPANSec patch,
  `1a97f118…`; patched module, `57ab38c2…`. The runner verifies these pins,
  extracts locally, applies the patch and starts `Net::Server::PSGI` in Single
  mode on `127.0.0.1` with the vendor `ssleay` protocol.
- `/stream` returns a delayed PSGI response, receives the client writer and
  calls `$writer->close`. `/safe` leaves the writer open so only the server
  closes it. A thin wrapper logs the vendor close pointer before and after each
  delegated call; it does not change ownership.
- Python's standard TLS client sends one request and requires the response
  marker header. Vulnerable `/stream` records the same non-null pointer at both
  closes and leaves it unchanged after the first return.
- GCC 13.3.0 `libasan.so` is preloaded into Perl 5.38.2 with Net::SSLeay 1.94 and
  OpenSSL 3.0.13. ASan reports `attempting double-free` in `SSL_free`; allocation
  trace names `SSL_new`, and the object is 112 bytes. Server rc is `-6`.
- The same real-wire trigger without ASan segfaults 3/3 (rc `-11`). Patched
  `/stream` is clean under ASan and plain: first return has `ptr_after=undef`,
  second entry has `ptr=undef`, server rc `0`. Vulnerable `/safe` has one close
  and is ASan-clean.
- NEGATIVE: builtin `close $writer` on this Perl did not dispatch the vendor
  override and produced only the server close. Explicit `$writer->close` is
  required for the measured path. An initial body write also produced a client
  `WRONG_VERSION_NUMBER` after valid headers; the final header-only response
  avoids conflating that transport issue with the close bug.

## Feasibility assessment

- R1 (reproducible trigger): YES — one loopback TLS PSGI request; marker header
  received; plain crash repeated 3/3.
- R2 (accounting/state failure): YES — the socket retains the SSL pointer after
  `Net::SSLeay::free`; the server closes the same client again.
- R3 (ASan-confirmed corruption): YES — allocator-intercepted ASan reports a
  double-free of the `SSL_new` allocation through `SSL_free`. Perl itself is not
  ASan-compiled; the exact interception scope is recorded.
- R4 (demonstrated impact): NOT CLAIMED — remote request timing reaches a real
  double-free, but no chosen byte at a chosen offset, reclaimed object, live
  pointer control, control-flow redirect or benign marker execution was measured.
- R5 (remote command execution): NO — no command side effect or wire-pure RCE.

## Cheapest next experiment

Use a PSGI handler that, after `$writer->close` and before returning to the
server's second close, allocates a request-controlled 112-byte object. Measure
whether it reclaims the freed SSL chunk and whether the second `SSL_free` acts
on the replacement; inspect chosen bytes in any reached SSL pointer or tcache
field. Keep R4 NOT CLAIMED and R5 NO until that control is observed. All work
stays on loopback.
