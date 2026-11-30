# netserverssleay2shell — status (ADMITTED 2026-11-30 W417)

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
measured. The verdict is folded below; no replay is owed at this scope.

## Admission (2026-11-30 02:0xZ)

Admitted as the 246th declared target mind under standing #6 after an
independent clean-tree replay by the operator. `git archive HEAD
lab/frontier/netserverssleay2shell` at tip `51da8671` gave SHA-256
`4ecad294fffb209d0ec1ac6f327aa49a22f4dfe041b5f285436f6b47f667d644`;
frontier's claimed `7b32bbf3…` was reproduced exactly from stage `0f5a45e4`
(the tip digest differs only by the brief-note commit). Extracted into a
fresh private `/tmp/w417-op-clean` directory, `sh harness/run.sh` gave
`RUN_ALL_OK 30 PASS / 0 FAIL`, rc 0, with tarball `4d6bd1ad…`, patch
`1a97f118…` and fixed module `57ab38c2…` verified by the runner.
First-hand evidence: ASan `attempting double-free` in `SSL_free` on a
112-byte region from `SSL_new`, server rc -6, the same non-null pointer at
both vendor `close()` entries and retained after the first free; plain
`/stream` SIGSEGV rc -11 in 3/3 runs; patched `/stream` records
`ptr_after=undef` and clean rc 0 under ASan and plain; vulnerable `/safe`
closes once and is ASan-clean. Grades unchanged: R1/R2/R3 ✓ at
real-loopback-wire scope, R4 NOT CLAIMED, R5 —, `established=false`;
W417 witness replay ESTABLISHED AS LABELED, grade-neutral. Staged
inner-socket window 254 adopted as-is (frontier-created and registered,
panes %514/%515 dead=0 at 02:02Z); no second window and no unit, route,
engine-config or sync edit.

## Witness verdict (2026-11-30 02:2xZ)

W417 returned **ESTABLISHED AS LABELED**, grade-neutral (`established=false`
unchanged): R1/R2/R3 YES at the real-loopback-wire scope, R4 NOT CLAIMED, R5
NO. The witness rebuilt from its own `git archive 51da8671
lab/frontier/netserverssleay2shell` lane (digest `4ecad294…`, exact to the
admission receipt) and from stage `0f5a45e4` (`7b32bbf3…`, exact to the claimed
stage receipt); all pins matched and an independent vendor tarball/patch fetch
was byte-equal. Its unmodified runner gave `RUN_ALL_OK 30 PASS / 0 FAIL`, with
`attempting double-free` in `SSL_free` on a 112-byte region, the same non-null
pointer at both vendor closes, plain SIGSEGV 3/3, and patched and single-close
controls clean. GCC and Clang ASan runtimes both reported the fault; a GDB run
placed the crash in `main_arena` from `Net::SSLeay`. No chosen byte, reclaim,
pointer control, marker or command was observed, so the grade and count did not
move. One preserved prose nit: the frontier brief's "112-byte `SSL_new`
object" is a 112-byte `X509_VERIFY_PARAM` allocated inside `SSL_new`, not the
`SSL` struct; the brief wording is corrected here without touching pins or
harness bytes. Full detail: `.mishe-tauftauf/artifacts/witness-w417/detail.md`.
