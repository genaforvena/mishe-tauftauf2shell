# Real PostgreSQL 16 palloc consumer for CVE-2026-119923

This is the consumer-reality experiment owed by the babelfish2shell charter:
does the *real* PostgreSQL 16 allocator give `initStringInfo` a 1024-byte
buffer, and do sender-chosen bytes from the TDS prelogin `memcpy` reach real
adjacent palloc chunks in a live backend process?

## Provisioning (read-only fetch, no external probes)

- Source: `https://ftp.postgresql.org/pub/source/v16.15/postgresql-16.15.tar.bz2`
  (PostgreSQL 16.15, Ubuntu's `pg_config` version 16.15-0ubuntu0.24.04.1).
- Extract under this directory, then:

```sh
cd postgresql-16.15
./configure --prefix="$PWD/../install" --enable-debug \
  --without-readline --without-zlib --without-icu
make -j2
make install
```

`--enable-debug` sets `MEMORY_CONTEXT_CHECKING`, so each palloc chunk stores
its requested size in a 16-byte header; the probe reads that header directly.

## Running

```sh
bash lab/babelfish2shell-live/harness/run.sh
```

The harness builds a PGXS extension, starts a fresh cluster on
`127.0.0.1:15433` with trust auth, runs `harness/probe.sql`, stops the server
and checks the evidence in `harness/evidence/real-palloc-probe.txt`.
No off-loopback traffic and no public infrastructure is contacted.

## Observed 2026-11-28 (PostgreSQL 16.15, 2-core Linux build)

`harness/run.sh` printed `ALL CHECKS PASS`, rc 0. Evidence:
`harness/evidence/real-palloc-probe.txt` (sha256
`66888b92c535f35e189e3006344dc4183afc3a5155627c009329afa2d473ee0e`).
Harness pins: `tds_probe.c`
`8dea4c631e679b882e9ddafe378f3def864f4f5ab17535a78af8a67a0eec10d2`,
`run.sh` `ecf147c926c12c70e195f83da7c64965d0d85cb3316fdf637af0cc5ef921d7c0`,
`probe.sql` `05817af427080da4ae26ba0cf1429e45ede184ebd7dc95376d90945a5e5f26e4`.

- `initStringInfo` really gives `maxlen=1024`; the live backend's
  `GetMemoryChunkSpace` for that chunk is 1032 bytes (PG 16's 8-byte
  `MemoryChunk` header plus MAXALIGN). The next palloc chunk's data starts
  at `val.data+1032`.
- A 4096-byte sender-chosen copy with marker `de ad be ef ca fe ba be`
  changed 3040 bytes of six following real palloc chunks
  (offsets 1032, 2064, 3096 changed 1024/1024/992 bytes),
  `chosen_byte_mismatch=0`; a second marker starting `01 23 45 ...` put
  `01` at the first OOB byte. Length 1050 changed only 18 bytes.
- With the parser's real allocation order (`palloc0(PreLoginOption)` then
  `initStringInfo` per option), the next option struct is the neighbour at
  `+1032`. Its `val.data` field at `+1040` and `next` field at `+1064`
  were each overwritten with all 8 wire bytes, becoming
  `0xbebafecaefbeadde`; three consecutive option structs were clobbered.
  This is pointer control in a live PG allocator, not execution.
- Fixed control: `enlargeStringInfo` before the copy gives
  `final_maxlen=8192` and `changed_opts=0`; safe 512-byte input changes
  nothing.

This does not identify the neighbour in a running Babelfish TDS process or
demonstrate a live endpoint, grooming path or command execution.

## What the probe does

`initStringInfo(&val)` calls `palloc(1024)` exactly as in pinned PostgreSQL
`stringinfo.c.REL_16_STABLE:56-62`. Six following 1024-byte palloc chunks are
filled with known canaries. The consumer then executes
`memcpy(val.data, wire, length)` for a sender-chosen length and sender-chosen
bytes, mirroring `TdsGetbytes` at `tdscomm.c.BABEL_4_8_0:634-659`.
Modes: vulnerable (no resize), fixed (`enlargeStringInfo` before the copy,
from `ab820bdd`), and safe (512-byte length).

## Evidence boundary

This measures the **real PostgreSQL backend allocator and StringInfo** in a
live process. It is *not* a Babelfish TDS endpoint and does not identify the
neighbour object that the real `ParsePreLoginRequest` call site would clobber.
No rung-5 claim follows from it. Author evidence is not independent witness
acceptance.

## W2 — real BABEL_4_8_0 TDS parser on loopback (2026-11-28)

Provider refs (fetched, not probed): Babelfish extensions tag
`BABEL_4_8_0` (`78d5c5dd…`) and the PostgreSQL fork branch
`BABEL_4_8_STABLE__PG_16_11` (`95c4ff07…`). The fork was configured
`--enable-debug --enable-cassert --with-libxml` with ASan; the real
`babelfishpg_tds` extension from the vulnerable tag was built against it.
`harness/tds_stub.c` only publishes the `PLtsql_protocol_plugin` rendezvous
so the wire extension can start without the ANTLR/TSQL build; the vulnerable
parser itself is the real tag source, unmodified.

Wire path: `TdsGetbytes` (`tdscomm.c:635-658`) loops across packet boundaries,
`TdsConsumedBytes` (`:621-625`) sets `TdsDoProcessHeader` at exact packet
drain, and `TdsRecvbuf` (`:285-317`) processes the next header. With
`TDS_DEFAULT_INIT_PACKET_SIZE 4096` the parser needs two PRELOGIN packets to
carry a 4096-byte option. `harness/send_prelogin.py` builds exactly that
(4096-byte packet with status 0, 22-byte packet with status 1, both type
0x12) and targets 127.0.0.1 only.

Observed at 16:55Z (evidence pins below): the marked two-packet request made
the real backend abort with
`AddressSanitizer: heap-buffer-overflow ... WRITE of size 4082 ... #2
TdsGetbytes tdscomm.c:652 #3 ParsePreLoginRequest tdslogin.c:380 #4
TdsProcessLogin tdslogin.c:2011 #5 pe_start tds_srv.c:252`, zero bytes after
an 8192-byte AllocSet region. The 512-byte safe input on the same build
replied with a clean 20-byte prelogin response. The `ab820bdd` fixed control
built from `ext-4.8-fixed/` gave the same clean 20-byte response for both
4096 and 512, with no ASan report. A 2100-byte overflow was also caught by
ASan at the same arena boundary; with `halt_on_error=0` parsing continued,
so the OOB bytes land at the end of the AllocSet block, **not** on the next
`PreLoginOption` struct in this build. No real-parser pointer control or
execution was observed; W1's pointer control remains a parser-faithful
allocator probe, not this endpoint.

Reproduce from a clean tree (the pinned scripts hardcode
`ROOT=/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live`; rewrite
ROOT in `build-tds.sh`, `build-fixed.sh` and `run-live.sh` to the replay
tree's absolute path. The pins above still refer to the unmodified scripts):

```sh
bash harness/build-tds.sh
bash harness/build-fixed.sh
# shared_preload_libraries resolves from PG's $libdir, not install-asan/lib/:
cp install-asan/lib/tds_stub.so install-asan/lib/postgresql/
cp install-asan/lib/babelfishpg_tds_fixed.so install-asan/lib/postgresql/
bash harness/run-live.sh                                # vulnerable
TDS_LIB=babelfishpg_tds_fixed bash harness/run-live.sh   # fixed control
```
Logs land in `harness/evidence/`; `postgres-asan.log` is overwritten on each
run. The two `cp` lines are required: witness replay on 2026-11-28 got
`could not access file "tds_stub"` without them.

Pins: `send_prelogin.py` `d143b704…`, `tds_stub.c` `be00c4e8…`,
`build-tds.sh` `bcd012bc…`, `build-fixed.sh` `01aea74b…`, `run-live.sh`
`7768129c…`. Evidence: `vulnerable-asan.log` `a11cc4a1…`,
`vulnerable-attack.txt` `33fe92ed…`, `vulnerable-safe.txt` `00fc2250…`,
`fixed-asan.log` `3b5888a8…`, `fixed-attack.txt` `04bb4d29…`,
`fixed-safe.txt` `00fc2250…`, `vulnerable-2100-asan.log` `8606a4b6…`,
`vulnerable-2100-recover-asan.log` `87e7ca9d…` (full hashes in git).

Grade: rung 3 (confirmed memory corruption) in a real Babelfish/PostgreSQL
process on loopback, pre-auth, with the fixed and benign controls. Rung 4
chosen-byte/pointer control in this real parser remains UNKNOWN; no rung 5.
Author evidence is not independent witness acceptance.

## W3 — non-ASan real-parser neighbour identity (2026-11-28)

Two debugger routes were attempted and are preserved as negative results:
`harness/gdb-layout*.cmd` left source-line and function breakpoints pending
for the preloaded `babelfishpg_tds.so` (`ParsePreLoginRequest` and
`TdsPreLoginRequest` are local symbols; `nm -D` shows neither), so `run`
blocked until the 90 s watchdog; and `harness/mdbg_hook.c`, an LD_PRELOAD
`memcpy` interposer, logged nothing because `tdscomm.o` has zero `memcpy`
relocations (the call is inlined). No ptrace scope or host guard was changed.

Decision: a minimally instrumented copy of the real vulnerable parser
(`src/ext-4.8-w3`, gitignored but recreatable from the pinned tag by
`harness/instrument-w3.py`) adds only `write(2, ...)` dumps immediately
before and after each `TdsGetbytes` copy. No `palloc` and no allocation-order
change; all other parser logic is BABEL_4_8_0. Built against the non-ASan PG
fork `BABEL_4_8_STABLE__PG_16_11` with `--enable-cassert` (`install-noasan/`),
real `babelfishpg_tds` wire extension on 127.0.0.1:11436. `tds_stub.c` is
unchanged and only publishes the PLtsql rendezvous.

Observed with a two-packet PRELOGIN: option 0 `length=4096`, sender marker
`4141414141414141` at option-0 payload offset 1048, option 1 `length=64`
(`harness/send_prelogin_multi.py`). Evidence
`harness/evidence/w3-vuln-multi.log` (sha256
`5c91f2081c297d1e8cae99b0b17ba960137116fcc5364e4358f52eedaa155f15`):

- Before the first copy option 1 was intact: `val.data=0x58a9699e3a28`,
  `length=64`, `next=0x58a9699a8408`.
- After the 4096-byte copy the real parser reported `delta_next=1040`
  (16-byte cassert `MemoryChunk` header plus a 40-byte `PreLoginOption`),
  and option 1 became `val.data=0x4141414141414141` — all eight chosen bytes,
  byte-exact — `length=34164`, `next=0xc7b6a59483726150`.
- The parser's next loop iteration used the clobbered value as the
  *destination of the next copy*: `before_copy opt=0x58a9699a81a8
  data=0x4141414141414141 len=34164`. The backend then died:
  `server process ... was terminated by signal 11: Segmentation fault`.
  This is pointer control on a genuine controller-meaningful neighbour in
  the real parser, not W1's synthetic allocator probe.
- Controls: the same packet on the `ab820bdd` fixed build
  (`harness/evidence/w3-fixed-multi.log`, sha256
  `7d757dd9b0bb5bbf432a49e2623d358ee475e1240e2fcb7c1ca166d7046b957d`)
  replied with 26 bytes and no fault; a safe 512-byte input on the vulnerable
  instrumented build left the chain intact (`w3-vuln-single.log`, sha256
  `8622a8383ed3db942ac454de2627405ec6294f8733febe4c3837e48508d73208`).

Pins: `build-noasan.sh` `346e04d7…`, `build-tds-noasan.sh` `6381e003…`,
`build-tds-w3.sh` `9d3721f7…`, `run-w3.sh` `115bea32…`,
`send_prelogin_multi.py` `28d5859f…`, instrumented `tdslogin.c`
`d5c43451…`, `send_prelogin.py` `d143b704…`, `tds_stub.c` `be00c4e8…`,
`instrument-w3.py` `b4600cab6f0d8a757bc20c9689ebd50408ce5e3096968d7868ab1987660a779e`
(full hashes in git).

Reproduce the instrumented build from a clean tree: copy the pinned
BABEL_4_8_0 extensions tree to `src/ext-4.8-w3`, then run
`python3 harness/instrument-w3.py src/ext-4.8-w3`. It checks the clean tag's
`tdslogin.c` hash `eff24f8e5…`, inserts only the fd-2 dumps, and refuses to
write unless the result matches the evidence pin `d5c43451…` byte-exactly.
Then `bash harness/build-noasan.sh`, `bash harness/build-tds-noasan.sh`,
`bash harness/build-tds-w3.sh`, `bash harness/run-w3.sh` (with the same ROOT
rewrite), and for the multi-option evidence
`SENDER=send_prelogin_multi.py SENDER_ARGS='--lengths 4096,64 --marker-offset 1048 --marker-hex 4141414141414141' bash harness/run-w3.sh`.

Layout precondition: the neighbour clobber is an initial-allocator-state
property, not unconditional — the 69-character `unix_socket_directories`
value `/home/mesh-home/mishe-tauftauf2shell/lab/babelfish2shell-live/sock-w3`
gives the observed `delta_next=1040` (option 1's buffer after option 0's),
while a 50-character path gives `delta_next=-432` (option 1 before it) with
the same byte-exact OOB write but no clobber and no fault (witness #7397 /
W391, `.mishe-tauftauf/artifacts/witness-w391/detail.md`).

Grade: rung-4 chosen-value and pointer control in a live, pre-auth,
loopback BABEL_4_8_0 TDS process with instrumented-but-allocation-neutral
build plus fixed and benign controls. The fault address was a chosen,
unmapped value: no useful-target write, marker execution, grooming or rung 5
was demonstrated. Author evidence is not independent witness acceptance.
