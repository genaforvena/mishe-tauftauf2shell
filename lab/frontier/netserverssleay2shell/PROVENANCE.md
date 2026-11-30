# PROVENANCE — netserverssleay2shell (CVE-2026-124302)

## Claim and vendor bytes (read-only provisioning, fetched 2026-11-30)

- CPANSec CNA record: <https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/124xxx/CVE-2026-124302.json>.
  Net::Server::Proto::SSLEAY through 2.018 frees the TLS session stored on a
  client socket without clearing it. A second close shuts down and frees the
  stale handle. The CNA names a remote PSGI streaming request and CWE-415.
- Vulnerable release: <https://cpan.metacpan.org/authors/id/B/BB/BBB/Net-Server-2.018.tar.gz>.
- Vendor patch: <https://security.metacpan.org/patches/N/Net-Server/2.018/CVE-2026-124302-r1.patch>.
  The patch changes `if (my $ssl = ${*$sock}{'SSLeay'})` to
  `if (my $ssl = delete ${*$sock}{'SSLeay'})` in `close()`.
- No fixed CPAN release was found in the CNA record. The fixed control is the
  vendor's CPANSec patch applied to the pinned 2.018 tarball, not a local guard.

| artifact | local file | SHA-256 |
| --- | --- | --- |
| Net-Server 2.018 release tarball | `src/Net-Server-2.018.tar.gz` | `4d6bd1adb0de600d6b44b9a8629b943fe86700b055186791ea397b7cf3a456b3` |
| CPANSec CVE-2026-124302-r1 patch | `src/CVE-2026-124302-r1.patch` | `1a97f118131d9a1c98a8950d3f01aa9699ed7f54da39155ccfe0847bbeb0eb64` |
| vulnerable `lib/Net/Server/Proto/SSLEAY.pm` | tarball member | `0622aeb031bbb41194cc0374b5c260440b2a0bc4cb3ba3e3ad8569844495cea2` |
| patched `lib/Net/Server/Proto/SSLEAY.pm` | generated fixed tree | `57ab38c21d68ccde1549ade8b9dd5beb65b7ecfee6dfb378d9c50da25aa890f2` |

`src/SHA256SUMS` records the tarball, patch and expected patched-module digest.
The runner verifies all three before starting a service.

## Source-bound mechanism

Pinned `lib/Net/Server/Proto/SSLEAY.pm:160-173`:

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

The socket hash entry is never deleted. `Net::Server::PSGI.pm:81-85` returns
the actual client object as the streaming writer. After the application closes
that writer, `Net::Server.pm:707-724` calls `$prop->{'client'}->close` again.
The second invocation reads the same stale pointer and reaches
`Net::SSLeay::free()` again. The vendor patch deletes the hash entry before the
first free, making the second close skip the SSL handle.

## Harness

- `harness/server.pl` loads exactly one pinned vendor tree, starts
  `Net::Server::PSGI` in Single mode on `127.0.0.1`, and speaks the vendor
  `ssleay` protocol. `/stream` invokes `$writer->close` as a PSGI streaming
  application; `/safe` leaves the writer open so only the server closes it.
- A thin logging wrapper around the vendor `close()` records the pointer on
  entry and after return. It delegates unchanged to the vendor method; it does
  not add a guard or alter ownership.
- `harness/client.py` makes one TLS request from Python's standard library and
  requires the `X-Frontier-Stream: yes` response header. It connects only to
  `127.0.0.1`.
- `harness/run.py` verifies pins, extracts the tarball under ignored
  `harness/.run/vendor`, applies the vendor patch to a fixed copy, generates a
  two-day self-signed lab certificate under `harness/.run`, and runs the matrix.
  ASan is preloaded into the system Perl process so OpenSSL/Net::SSLeay frees
  are allocator-intercepted; Perl itself is not ASan-compiled.

| harness file | SHA-256 |
| --- | --- |
| `server.pl` | `e551899cbeafa319c86985d120c0ead146a882fa65188d5f4cfd99c5f06c8666` |
| `client.py` | `a74c4be1f7add41202ed5eec50ed94124c356b06a745ca71940e928b83cbccd1` |
| `run.py` | `63192404e0ae230db35fc9b3287ac8e6dba283957f1fab52654278a570e67a2b` |
| `run.sh` | `e731b56d33e7af9c530004216d7c6fd0c2ae52b5d5ab90793df1e7b7e44ddb9a` |

## Command and observed output

```
sh lab/frontier/netserverssleay2shell/harness/run.sh
```

`RUN_ALL_OK 30 PASS / 0 FAIL`, rc 0, on Perl 5.38.2, Net::SSLeay 1.94,
OpenSSL 3.0.13 and GCC 13.3.0's `libasan.so`.

- Vulnerable `/stream` under ASan: client receives the marker header; the same
  non-null pointer enters vendor `close()` twice and remains unchanged after
  the first return. ASan reports `attempting double-free` in `SSL_free` for a
  112-byte region allocated by `SSL_new`; server rc `-6`.
- Vulnerable `/stream` plain: three of three runs receive the marker header and
  end with server rc `-11` (SIGSEGV), with the same stale pointer at both closes.
- Patched `/stream`, ASan and plain: first close records `ptr_after=undef`;
  second close enters with `ptr=undef`; server rc `0`, no ASan report.
- Vulnerable `/safe`, ASan: one close only, server rc `0`, no ASan report.

Raw evidence is under `harness/evidence/`; `observations.txt` is the compact
matrix. No off-loopback address is contacted.

## Preserved negatives and limits

- On this Perl 5.38.2, the builtin `close $writer` did not dispatch the vendor
  override and produced only the server's later close. The explicit method
  `$writer->close` is required for this harness's two-close path.
- An initial response-body write through the host Net::SSLeay 1.94 produced a
  client `WRONG_VERSION_NUMBER` after valid headers. The final trigger uses a
  header-only streaming response; response-body transport is not claimed.
- The ASan report confirms allocator-visible double-free corruption. It does
  not show chosen bytes at chosen offsets, a reclaimed object, pointer control,
  control-flow redirect or command execution. R4 is not claimed.
