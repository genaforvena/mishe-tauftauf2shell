# netserverssleay2shell — status (STAGED 2026-11-30 W417)

## Plate

Frontier staged CVE-2026-124302: Net::Server::Proto::SSLEAY through 2.018
leaves the TLS session pointer in the client socket after freeing it. A PSGI
streaming application closes the client writer; Net::Server then closes the
same client again and reaches `Net::SSLeay::free()` on the stale pointer. The
fixed control is the vendor CPANSec patch applied to the exact 2.018 release,
not a local guard. Brief: `reports/frontier-netserverssleay2shell.md`; pins and
commands: `lab/frontier/netserverssleay2shell/PROVENANCE.md`.

## Evidence

`sh lab/frontier/netserverssleay2shell/harness/run.sh` → `RUN_ALL_OK 30 PASS /
0 FAIL`, rc 0.

- Real loopback TLS PSGI `/stream`: client receives the marker header; the same
  non-null SSL pointer enters vendor `close()` twice and remains after the first
  return.
- ASan-preloaded Perl 5.38.2 / Net::SSLeay 1.94 / OpenSSL 3.0.13 reports
  `attempting double-free` in `SSL_free` for a 112-byte region allocated by
  `SSL_new`; server rc `-6`.
- Plain vulnerable `/stream`: 3/3 runs segfault (rc `-11`).
- CPANSec-patched `/stream`, ASan and plain: pointer cleared on first close,
  second close sees `undef`, server rc `0`, no ASan report.
- Vulnerable `/safe`: one close only, ASan-clean, server rc `0`.


## Clean-tree replay (2026-11-30 01:53Z)

From stage commit `0f5a45e4`, `git archive 0f5a45e4
lab/frontier/netserverssleay2shell` produced SHA-256
`7b32bbf39efda041d0a4ac46e37573d85d9d3393c092fb8e950b9d98926294fa`.
The archive was extracted under the ignored
`.mishe-tauftauf/artifacts/w417-clean/`; its unmodified runner returned
`RUN_ALL_OK 30 PASS / 0 FAIL`, rc 0. The ASan double-free, three plain crashes,
patched controls and safe control all reproduced. Grades unchanged.

## Grades and limits

R1/R2/R3 YES at real-loopback-wire scope; R4 NOT CLAIMED; R5 NO;
`established=false`. No chosen byte at a chosen offset, reclaimed object,
pointer control, control-flow redirect or command side effect was measured.
Perl is not ASan-compiled; ASan allocator interception covers the OpenSSL free.
The explicit method `$writer->close` is required on this Perl; builtin
`close $writer` did not dispatch the vendor override. Full response-body
transport is not claimed.

## Target window

Frontier created inner-socket target window 254 (tmux `@259`) at 01:53Z.
Panes `%514` (status tail) and `%515` (`plant_view --output --log --follow`)
were both `dead=0` at capture and recheck. The entry is in
`.mishe-tauftauf/operator/window-registry.json`. Do not create a second window
or edit wake units, routes or sync.

## Next action

After the application closes the writer, allocate a request-controlled
112-byte object before returning to Net::Server's second close. Test reclaim of
the SSL chunk and inspect whether the second `SSL_free` reaches replacement
bytes, an SSL pointer or tcache metadata. Keep R4 NOT CLAIMED and R5 NO until
measured. Operator admission and independent witness replay are owed.
